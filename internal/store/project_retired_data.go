package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const projectRetiredDataGCSchemaVersion = 22
const RetiredDataDispatched = "retired_data_dispatched"
const RetiredDataHoldEvent = "retired_data_hold_result"

type RetiredDataIntent struct {
	Volume         domain.Volume `json:"volume"`
	IdentitySHA256 string        `json:"identity_sha256"`
	UUID           string        `json:"vm_uuid"`
	ReleasedGiB    int           `json:"released_gib"`
}

func retiredDataIndex(vm domain.VmRecord, volumeID string) int {
	return slices.IndexFunc(vm.RetiredData, func(d domain.RetiredData) bool { return d.VolumeID == volumeID })
}

func (s *Store) retiredDataBindingLocked(vm domain.VmRecord, volumeID string) (RetiredDataIntent, error) {
	refuse := sgError(domain.CodeConflict, "retired DATA is held, in use or outside its recorded retirement")
	i := retiredDataIndex(vm, volumeID)
	if s.project == nil || vm.State != domain.VmDestroyed || !vm.RetainDataRetirement || i < 0 ||
		vm.RetiredData[i].Held || vm.RetiredData[i].Collected {
		return RetiredDataIntent{}, refuse
	}
	var eligible bool
	err := s.db.QueryRow(`SELECT
		EXISTS(SELECT 1 FROM operations WHERE vm_id=? AND op_type='retire' AND status='succeeded'
			AND expected_vm_version=? AND json_extract(payload,'$.retirement_contract')=?)
		AND EXISTS(SELECT 1 FROM operations WHERE vm_id=? AND op_type='gc' AND status='succeeded'
			AND expected_vm_version>?)`, vm.VmID, vm.RetainDataRetirementVersion, domain.RetiredDataGCContract,
		vm.VmID, vm.RetainDataRetirementVersion).Scan(&eligible)
	if err != nil || !eligible {
		if err == nil {
			err = refuse
		}
		return RetiredDataIntent{}, err
	}
	j := slices.IndexFunc(vm.Volumes, func(v domain.Volume) bool { return v.VolumeID == volumeID })
	if j < 0 || vm.Volumes[j].Kind != "data" || !vm.Volumes[j].DataProtected || vm.Volumes[j].OwnerVmID != vm.VmID {
		return RetiredDataIntent{}, refuse
	}
	volume := vm.Volumes[j]
	var referenced bool
	err = s.db.QueryRow(`SELECT
		EXISTS(SELECT 1 FROM vms WHERE vm_id<>? AND instr(payload,?)>0)
		OR EXISTS(SELECT 1 FROM operations WHERE status IN ('pending','running','blocked')
			AND op_type<>? AND (instr(payload,?)>0 OR (vm_id=? AND
              (expected_vm_version IS NULL OR expected_vm_version=?))))`,
		vm.VmID, volume.Path, domain.OpCollectRetiredData, volume.Path, vm.VmID, vm.Version).Scan(&referenced)
	if err != nil || referenced {
		if err == nil {
			err = refuse
		}
		return RetiredDataIntent{}, err
	}
	var size int
	switch {
	case volume.VolumeID == "data-1" && volume.Profile == "":
		size, err = s.projectDataDiskGBLocked(vm.VmID)
	case volume.VolumeID == domain.SecondaryDataID && volume.Profile == domain.SecondaryDataProfile:
		err = s.db.QueryRow(`SELECT json_extract(payload,'$.size_gb') FROM operations WHERE vm_id=?
			AND op_type='volume' AND status='succeeded' AND json_extract(payload,'$.action')=?
			AND json_extract(payload,'$.volume_id')='data-1'`, vm.VmID, domain.SecondaryDataCreate).Scan(&size)
	default:
		return RetiredDataIntent{}, sgError(domain.CodeOwnership, "unsupported retired DATA reservation")
	}
	if err != nil || size <= 0 {
		if err == nil {
			err = refuse
		}
		return RetiredDataIntent{}, err
	}
	return RetiredDataIntent{Volume: volume, UUID: vm.LibvirtUUID, IdentitySHA256: vm.RetiredData[i].IdentitySHA256, ReleasedGiB: size}, nil
}

func (s *Store) CheckRetiredDataBinding(vm domain.VmRecord, volumeID string) (RetiredDataIntent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.getVMLocked(vm.VmID)
	if err != nil {
		return RetiredDataIntent{}, err
	}
	if current.Version != vm.Version {
		return RetiredDataIntent{}, sgError(domain.CodeOCC, "retired DATA version changed")
	}
	return s.retiredDataBindingLocked(current, volumeID)
}

func (s *Store) BeginRetiredDataGC(vmID, volumeID string, version int, now float64, window ...time.Time) (domain.Operation, error) {
	var until time.Time
	if len(window) == 1 {
		until = window[0]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	vm, err := s.getVMLocked(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	if vm.Version != version {
		return domain.Operation{}, sgError(domain.CodeOCC, "retired DATA version changed")
	}
	intent, err := s.retiredDataBindingLocked(vm, volumeID)
	if err != nil {
		return domain.Operation{}, err
	}
	if deadline := vm.RetiredData[retiredDataIndex(vm, volumeID)].NotBefore; deadline <= 0 ||
		math.IsNaN(now) || math.IsInf(now, 0) || (now < deadline && !domain.RetirementWindowOpen(until)) {
		return domain.Operation{}, sgError(domain.CodeConflict, "retired DATA deadline has not elapsed")
	}
	token := fmt.Sprintf("retired-data-gc/%s/%s/%d", vmID, volumeID, version)
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		return prior, nil
	}
	if !opNotFound(err) {
		return domain.Operation{}, err
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return domain.Operation{}, err
	}
	clock := time.Now()
	ts := float64(clock.UnixNano()) / 1e9
	op := domain.Operation{OperationID: fmt.Sprintf("op-%d", clock.UnixNano()), OpType: domain.OpCollectRetiredData,
		VmID: vmID, Status: domain.OpRunning, Stage: RetiredDataDispatched, ExpectedVmVersion: &version,
		ClientToken: token, Payload: string(raw), CreatedAt: ts, UpdatedAt: ts}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,expected_vm_version,
		client_token,payload,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		op.OperationID, op.OpType, op.VmID, op.Status, op.Stage, version, token, op.Payload, ts, ts); err != nil {
		return op, err
	}
	if err = s.claimVMOpLocked(vmID, op.OperationID, version, nil); err != nil {
		return op, err
	}
	return op, s.sgCommitLocked()
}

func (s *Store) VerifyRetiredDataDispatch(vm domain.VmRecord, opID string) (RetiredDataIntent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyRetiredDataDispatchLocked(vm, opID)
}

func (s *Store) verifyRetiredDataDispatchLocked(vm domain.VmRecord, opID string) (RetiredDataIntent, error) {
	bad := sgError(domain.CodeConflict, "retired DATA collection dispatch or fence changed")
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return RetiredDataIntent{}, err
	}
	var recorded RetiredDataIntent
	if op.VmID != vm.VmID || op.OpType != domain.OpCollectRetiredData || op.Status != domain.OpRunning ||
		op.Stage != RetiredDataDispatched || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version ||
		json.Unmarshal([]byte(op.Payload), &recorded) != nil {
		return RetiredDataIntent{}, bad
	}
	current, err := s.getVMLocked(vm.VmID)
	if err != nil {
		return RetiredDataIntent{}, err
	}
	var fence sql.NullString
	if err = s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=?`, vm.VmID).Scan(&fence); err != nil {
		return RetiredDataIntent{}, err
	}
	if current.Version != vm.Version || fence.String != opID {
		return RetiredDataIntent{}, bad
	}
	actual, err := s.retiredDataBindingLocked(current, recorded.Volume.VolumeID)
	if err != nil {
		return RetiredDataIntent{}, err
	}
	if actual != recorded {
		return RetiredDataIntent{}, bad
	}
	return actual, nil
}

func (s *Store) CompleteRetiredDataGC(vm domain.VmRecord, opID string) (domain.Operation, error) {
	_, op, err := s.completeClaimedOp(vm, vm.Version, opID, domain.OpCollectRetiredData, false, false)
	return op, err
}

func (s *Store) checkRetiredDataChangeLocked(prior, next domain.VmRecord, op domain.Operation) error {
	bad := sgError(domain.CodeConflict, "invalid retired DATA transition")
	if prior.Version != next.Version || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != prior.Version {
		return bad
	}
	if op.OpType == domain.OpCollectRetiredData {
		intent, err := s.verifyRetiredDataDispatchLocked(prior, op.OperationID)
		if err != nil {
			return err
		}
		prior.RetiredData[retiredDataIndex(prior, intent.Volume.VolumeID)].Collected = true
		prior.Volumes = slices.DeleteFunc(prior.Volumes, func(v domain.Volume) bool { return v == intent.Volume })
		if !reflect.DeepEqual(prior, next) {
			return bad
		}
		return nil
	}
	var request struct {
		VolumeID string `json:"volume_id"`
	}
	if json.Unmarshal([]byte(op.Payload), &request) != nil || op.Status != domain.OpPending ||
		(prior.State != domain.VmQuarantined && prior.State != domain.VmDestroyed) {
		return bad
	}
	i := retiredDataIndex(prior, request.VolumeID)
	if i < 0 || prior.RetiredData[i].Collected || len(prior.RetiredData) != len(next.RetiredData) {
		return bad
	}
	wanted := &prior.RetiredData[i]
	holding := op.OpType == domain.OpHoldRetiredData
	if wanted.Held == holding {
		return bad
	}
	wanted.Held = holding
	if !holding {
		deadline := next.RetiredData[i].NotBefore
		if math.IsNaN(deadline) || math.IsInf(deadline, 0) || deadline < op.CreatedAt+domain.RetiredDataRetentionSeconds {
			return bad
		}
		wanted.NotBefore = deadline
	}
	if !reflect.DeepEqual(prior, next) {
		return bad
	}
	return s.appendLiveAuditLocked(op.OperationID, RetiredDataHoldEvent, map[string]any{
		"volume_id": wanted.VolumeID, "held": wanted.Held, "not_before": wanted.NotBefore,
	})
}
