package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const (
	OpScheduleSSDDataErase domain.OpType = "project_ssd_data_erase_schedule"
	OpEraseSSDData         domain.OpType = "project_ssd_data_erase"
	SSDDataEraseDispatched               = "ssd_data_erase_dispatched"
)

type SSDDataEraseIntent struct {
	VMID                 string        `json:"vm_id"`
	UUID                 string        `json:"vm_uuid"`
	Volume               domain.Volume `json:"volume"`
	Device, Inode        uint64
	Size, Modified       int64
	NotBefore            int64 `json:"not_before"`
	ReleasedGiB          int   `json:"released_gib"`
	OriginalDiskLimitGiB int64 `json:"original_disk_limit_gib"`
}

// CheckSSDDataEraseBinding keeps the opt-in and path in the project policy.
// No caller can choose an arbitrary DATA file or release a different quota.
func (s *Store) CheckSSDDataEraseBinding(vm domain.VmRecord, volume domain.Volume) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkSSDDataEraseBindingLocked(vm, volume)
}

func (s *Store) checkSSDDataEraseBindingLocked(vm domain.VmRecord, volume domain.Volume) (int, error) {
	if s.project == nil || s.project.SecondaryData == nil || !s.project.SecondaryData.Matches(vm) ||
		!vm.DataProtected || vm.RetainDataRetirement ||
		(vm.State != domain.VmActive && vm.State != domain.VmStopped) {
		return 0, sgError(domain.CodePolicyDeny, "project SSD retirement is outside its pinned managed VM")
	}
	expected := filepath.Join(s.project.StorageRoot, vm.Name, "data", "data.qcow2")
	if volume.VolumeID != "data-1" || volume.Path != expected || volume.Kind != "data" ||
		volume.OwnerVmID != vm.VmID || !volume.DataProtected || volume.Profile != "" {
		return 0, sgError(domain.CodeOwnership, "original protected DATA identity differs")
	}
	var old, ssd int
	for _, listed := range vm.Volumes {
		if listed == volume {
			old++
		}
		if listed.VolumeID == domain.SecondaryDataID && listed.Kind == "data" && listed.DataProtected &&
			listed.OwnerVmID == vm.VmID && listed.Profile == domain.SecondaryDataProfile &&
			listed.Path == filepath.Join(filepath.Dir(expected), "ssd", "home.qcow2") {
			ssd++
		}
	}
	var promotions int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE vm_id=? AND op_type='volume'
		AND status='succeeded' AND json_extract(payload,'$.action')='promote'
		AND json_extract(payload,'$.volume_id')=?`, vm.VmID, domain.SecondaryDataID).Scan(&promotions); err != nil {
		return 0, err
	}
	if old != 1 || ssd != 1 || promotions != 1 {
		return 0, sgError(domain.CodeOwnership, "DATA retirement requires the recorded SSD promotion")
	}
	return s.projectDataDiskGBLocked(vm.VmID)
}

// BeginSSDDataEraseSchedule serializes both OCC and the lifetime one-schedule
// rule under the same journal writer. The operation has no host effect.
func (s *Store) BeginSSDDataEraseSchedule(intent SSDDataEraseIntent, version int, token string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil {
		return domain.Operation{}, sgError(domain.CodePolicyDeny, "project journal required")
	}
	if _, err := projectTokenActor(token, s.project.Authority()); err != nil {
		return domain.Operation{}, err
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		if prior.OpType != OpScheduleSSDDataErase || prior.VmID != intent.VMID ||
			prior.ExpectedVmVersion == nil || *prior.ExpectedVmVersion != version {
			return domain.Operation{}, sgError(domain.CodeConflict, "SSD retirement original intent differs")
		}
		return prior, nil
	}
	if !opNotFound(err) {
		return domain.Operation{}, err
	}
	vm, err := s.getVMLocked(intent.VMID)
	if err != nil {
		return domain.Operation{}, err
	}
	if vm.Version != version || vm.LibvirtUUID != intent.UUID || vm.State != domain.VmActive {
		return domain.Operation{}, sgError(domain.CodeOCC, "SSD retirement VM version or state differs")
	}
	released, err := s.checkSSDDataEraseBindingLocked(vm, intent.Volume)
	if err != nil || released != intent.ReleasedGiB || released < 1 {
		return domain.Operation{}, sgError(domain.CodeOwnership, "SSD retirement capacity differs")
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE vm_id=? AND op_type=?`, intent.VMID, OpScheduleSSDDataErase).Scan(&count); err != nil {
		return domain.Operation{}, err
	}
	if count != 0 {
		return domain.Operation{}, sgError(domain.CodeConflict, "SSD retirement already scheduled")
	}
	var fence sql.NullString
	if err := s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=?`, vm.VmID).Scan(&fence); err != nil {
		return domain.Operation{}, err
	}
	if fence.Valid {
		return domain.Operation{}, sgError(domain.CodeConflict, "SSD retirement VM is fenced")
	}
	intent.OriginalDiskLimitGiB = s.project.MaxDisk
	if int64(released) >= intent.OriginalDiskLimitGiB {
		return domain.Operation{}, sgError(domain.CodeStorageFull, "retirement would exhaust the project disk limit")
	}
	op, err := s.insertSSDDataEraseScheduleLocked(intent, version, token)
	if err != nil {
		return op, err
	}
	_, err = s.db.Exec(`COMMIT`)
	return op, err
}

func (s *Store) checkSSDDataEraseCompletionLocked(vm domain.VmRecord, op domain.Operation, expectedVersion int) error {
	bad := sgError(domain.CodeOwnership, "SSD protected DATA removal binding differs")
	if op.OpType != OpEraseSSDData || op.VmID != vm.VmID || op.ExpectedVmVersion == nil ||
		*op.ExpectedVmVersion != expectedVersion || op.Status != domain.OpRunning || op.Stage != SSDDataEraseDispatched {
		return bad
	}
	var intent SSDDataEraseIntent
	if json.Unmarshal([]byte(op.Payload), &intent) != nil || intent.VMID != vm.VmID || intent.UUID != vm.LibvirtUUID {
		return bad
	}
	var scheduled string
	if err := s.db.QueryRow(`SELECT payload FROM operations WHERE operation_id=? AND op_type=?
		AND vm_id=? AND status='succeeded'`, strings.TrimPrefix(op.ClientToken, "ssd-data-erase/"),
		OpScheduleSSDDataErase, vm.VmID).Scan(&scheduled); err != nil || scheduled != op.Payload {
		return bad
	}
	prior, err := s.getVMLocked(vm.VmID)
	if err != nil {
		return err
	}
	released, err := s.checkSSDDataEraseBindingLocked(prior, intent.Volume)
	if err != nil || released != intent.ReleasedGiB || intent.NotBefore <= 0 || (math.IsNaN(op.CreatedAt) || math.IsInf(op.CreatedAt, 0)) ||
		op.CreatedAt < float64(intent.NotBefore) {
		return bad
	}
	var volumes []domain.Volume
	for _, v := range prior.Volumes {
		if v != intent.Volume {
			volumes = append(volumes, v)
		}
	}
	prior.Volumes = volumes
	if !reflect.DeepEqual(prior, vm) {
		return bad
	}
	return nil
}

func (s *Store) insertSSDDataEraseScheduleLocked(intent SSDDataEraseIntent, version int, token string) (domain.Operation, error) {
	now := time.Now()
	if intent.Inode == 0 || intent.Size <= 0 || intent.NotBefore < now.Unix()+int64(domain.DefaultRetirementRetention().DataSeconds)-1 {
		return domain.Operation{}, sgError(domain.CodeUsage, "invalid protected DATA retirement deadline or file identity")
	}
	payload, err := json.Marshal(intent)
	if err != nil {
		return domain.Operation{}, err
	}
	ts := float64(now.UnixNano()) / 1e9
	op := domain.Operation{OperationID: fmt.Sprintf("op-%d", now.UnixNano()), OpType: OpScheduleSSDDataErase,
		VmID: intent.VMID, Status: domain.OpSucceeded, Stage: "retain_until_due",
		ExpectedVmVersion: &version, ClientToken: token, Payload: string(payload), CreatedAt: ts, UpdatedAt: ts}
	_, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,expected_vm_version,
		client_token,payload,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		op.OperationID, op.OpType, op.VmID, op.Status, op.Stage, version, token, op.Payload, ts, ts)
	return op, err
}

func opNotFound(err error) bool {
	var pe *policy.Error
	return errors.As(err, &pe) && pe.Code == domain.CodeNotFound
}

func (s *Store) CompleteSSDDataErase(vm domain.VmRecord, expectedVersion int, opID string) (domain.Operation, error) {
	_, op, err := s.completeClaimedOp(vm, expectedVersion, opID, OpEraseSSDData, false, false)
	return op, err
}

func (s *Store) BeginSSDDataEraseDispatch(schedule domain.Operation, token string, version int) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	original, err := s.getOperationLocked(schedule.OperationID)
	var intent SSDDataEraseIntent
	if err != nil || original.OpType != OpScheduleSSDDataErase || original.Status != domain.OpSucceeded ||
		original.Payload != schedule.Payload || token != "ssd-data-erase/"+original.OperationID ||
		json.Unmarshal([]byte(original.Payload), &intent) != nil || original.VmID != intent.VMID ||
		intent.NotBefore <= 0 || time.Now().Unix() < intent.NotBefore {
		return domain.Operation{}, sgError(domain.CodePolicyDeny, "original SSD retirement is not due")
	}
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		return prior, nil
	}
	if !opNotFound(err) {
		return domain.Operation{}, err
	}
	vm, err := s.getVMLocked(intent.VMID)
	if err != nil {
		return domain.Operation{}, err
	}
	if vm.Version != version || vm.LibvirtUUID != intent.UUID {
		return domain.Operation{}, sgError(domain.CodeOCC, "SSD retirement VM changed before dispatch")
	}
	released, err := s.checkSSDDataEraseBindingLocked(vm, intent.Volume)
	if err != nil || released != intent.ReleasedGiB {
		return domain.Operation{}, sgError(domain.CodeOwnership, "SSD retirement dispatch binding changed")
	}
	usage, err := s.projectUsageLocked()
	if err != nil {
		return domain.Operation{}, err
	}
	if intent.OriginalDiskLimitGiB != s.project.MaxDisk || int64(released) >= usage.DiskLimit ||
		usage.Disk < int64(released) {
		return domain.Operation{}, sgError(domain.CodeStorageFull, "project disk limit changed during retention")
	}
	now := time.Now()
	ts := float64(now.UnixNano()) / 1e9
	op := domain.Operation{OperationID: fmt.Sprintf("op-%d", now.UnixNano()), OpType: OpEraseSSDData,
		VmID: vm.VmID, Status: domain.OpRunning, Stage: SSDDataEraseDispatched, ExpectedVmVersion: &version,
		ClientToken: token, Payload: original.Payload, CreatedAt: ts, UpdatedAt: ts}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,expected_vm_version,
		client_token,payload,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		op.OperationID, op.OpType, op.VmID, op.Status, op.Stage, version, token, op.Payload, ts, ts); err != nil {
		return op, err
	}
	if err := s.claimVMOpLocked(vm.VmID, op.OperationID, version, nil); err != nil {
		return op, err
	}
	_, err = s.db.Exec(`COMMIT`)
	return op, err
}

func (s *Store) projectDiskLimitLocked() (int64, error) {
	limit := s.project.MaxDisk
	if s.project.SecondaryData == nil {
		return limit, nil
	}
	var before, released int64
	err := s.db.QueryRow(`SELECT json_extract(payload,'$.original_disk_limit_gib'),json_extract(payload,'$.released_gib')
		FROM operations WHERE vm_id=? AND op_type=? AND status='succeeded'`,
		s.project.SecondaryData.VMID, OpEraseSSDData).Scan(&before, &released)
	if err == sql.ErrNoRows {
		return limit, nil
	}
	if err != nil {
		return 0, err
	}
	if before <= released || released <= 0 {
		return 0, sgError(domain.CodeUnknownState, "invalid committed disk limit change")
	}
	// An explicit later profile update sets its own limit.
	if limit == before {
		limit -= released
	}
	return limit, nil
}
