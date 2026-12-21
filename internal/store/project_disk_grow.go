package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const (
	GrowDiskPrepared   = "grow_disk_prepared"
	GrowDiskDispatched = "grow_disk"
)

// GrowDiskIntent identifies the exact writable generation that the owner may enlarge.
type GrowDiskIntent struct {
	FromGB       int    `json:"from_gb"`
	SizeGB       int    `json:"size_gb"`
	LibvirtUUID  string `json:"libvirt_uuid"`
	GenerationID string `json:"generation_id"`
	VolumeID     string `json:"volume_id"`
	Path         string `json:"path"`
	Data         bool   `json:"data,omitempty"`
}

func (s *Store) projectGrowIntentLocked(vm domain.VmRecord, sizeGB int, dataVolumeID string) (GrowDiskIntent, error) {
	var intent GrowDiskIntent
	if vm.State != domain.VmActive || vm.ActiveGenerationID == "" || vm.LibvirtUUID == "" || vm.RetainDataRetirement || len(vm.ImportedInventory) > 0 {
		return intent, sgError(domain.CodePolicyDeny, "disk growth requires a running managed VM")
	}
	if dataVolumeID != "" {
		return s.projectDataGrowIntentLocked(vm, sizeGB, dataVolumeID)
	}
	if sizeGB <= vm.DiskGB || vm.DiskGB < 1 || uint64(sizeGB) > math.MaxInt64>>30 {
		return intent, sgError(domain.CodeUsage, "target OS capacity must increase")
	}
	for _, volume := range vm.Volumes {
		if volume.VolumeID != vm.ActiveGenerationID+"-os" {
			continue
		}
		if intent.Path != "" || volume.Kind != "generation" || volume.OwnerVmID != vm.VmID || volume.DataProtected || !filepath.IsAbs(volume.Path) {
			return GrowDiskIntent{}, sgError(domain.CodeOwnership, "ambiguous active OS volume")
		}
		intent = GrowDiskIntent{FromGB: vm.DiskGB, SizeGB: sizeGB, LibvirtUUID: vm.LibvirtUUID, GenerationID: vm.ActiveGenerationID, VolumeID: volume.VolumeID, Path: volume.Path}
	}
	if intent.Path == "" {
		return intent, sgError(domain.CodeOwnership, "active generation OS volume is absent")
	}
	return intent, nil
}

func (s *Store) projectDataGrowIntentLocked(vm domain.VmRecord, sizeGB int, volumeID string) (GrowDiskIntent, error) {
	if !vm.DataProtected {
		return GrowDiskIntent{}, sgError(domain.CodePolicyDeny, "disk growth requires protected DATA")
	}
	fromGB, err := s.projectDataDiskGBLocked(vm.VmID)
	if err != nil {
		return GrowDiskIntent{}, err
	}
	if fromGB < 1 || sizeGB <= fromGB || uint64(sizeGB) > math.MaxInt64>>30 {
		return GrowDiskIntent{}, sgError(domain.CodeUsage, "target DATA capacity must increase")
	}
	var intent GrowDiskIntent
	for _, volume := range vm.Volumes {
		if volume.Profile == domain.SecondaryDataProfile {
			return GrowDiskIntent{}, sgError(domain.CodePolicyDeny, "disk growth requires the original DATA profile")
		}
	}
	for _, volume := range vm.Volumes {
		if volume.VolumeID != volumeID {
			continue
		}
		if intent.Path != "" || volume.Kind != "data" || volume.OwnerVmID != vm.VmID ||
			!volume.DataProtected || volume.Profile != "" || volume.SHA256 != "" || !filepath.IsAbs(volume.Path) {
			return GrowDiskIntent{}, sgError(domain.CodeOwnership, "ambiguous protected DATA volume")
		}
		intent = GrowDiskIntent{FromGB: fromGB, SizeGB: sizeGB, LibvirtUUID: vm.LibvirtUUID,
			GenerationID: vm.ActiveGenerationID, VolumeID: volumeID, Path: volume.Path, Data: true}
	}
	if intent.Path == "" {
		return intent, sgError(domain.CodeOwnership, "protected DATA volume is absent")
	}
	return intent, nil
}

func (s *Store) projectDataDiskGBLocked(vmID string) (int, error) {
	var count, size int
	err := s.db.QueryRow(`SELECT count(*), COALESCE(max(json_extract(payload, '$.data_disk_gb')), 0)
		+ (SELECT COALESCE(sum(json_extract(g.payload,'$.size_gb')-json_extract(g.payload,'$.from_gb')), 0)
			FROM operations g WHERE g.vm_id=? AND g.op_type='grow-disk' AND g.status='succeeded'
			AND json_extract(g.payload,'$.data')=1)
		FROM operations WHERE vm_id=? AND op_type='create' AND status='succeeded'`, vmID, vmID).Scan(&count, &size)
	if err != nil {
		return 0, err
	}
	if count != 1 {
		return 0, sgError(domain.CodeOwnership, "original project DATA capacity unknown")
	}
	return size, nil
}

func (s *Store) ProjectDataDiskGB(vmID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project != nil && s.project.SecondaryData != nil && s.project.SecondaryData.VMID == vmID {
		var promoted bool
		err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM operations
WHERE vm_id=? AND op_type='volume' AND status='succeeded'
AND json_extract(payload,'$.action')='promote' AND json_extract(payload,'$.volume_id')=?)`,
			vmID, domain.SecondaryDataID).Scan(&promoted)
		if err != nil {
			return 0, err
		}
		if promoted {
			return s.project.SecondaryData.SizeGB, nil
		}
	}
	return s.projectDataDiskGBLocked(vmID)
}

// DataVolumeID is empty for the original OS grow contract.
func (intent GrowDiskIntent) DataVolumeID() string {
	if intent.Data {
		return intent.VolumeID
	}
	return ""
}

// A completed project create plus its committed OS increases proves the capacity
// eligible for growth or retirement. Retiring unprotected DATA still needs
// the original explicit empty-DATA declaration.
func (s *Store) projectCreatedCapacityLocked(vm domain.VmRecord, retire bool) (string, error) {
	var count, matching int
	var token string
	err := s.db.QueryRow(`SELECT count(*), count(CASE WHEN status='succeeded'
		AND json_extract(payload,'$.name')=? AND json_extract(payload,'$.vcpus')=?
		AND json_extract(payload,'$.memory_mb')=? AND json_extract(payload,'$.disk_gb')+
			(SELECT COALESCE(sum(json_extract(g.payload,'$.size_gb')-json_extract(g.payload,'$.from_gb')),0)
			 FROM operations g WHERE g.op_type='grow-disk' AND g.vm_id=c.vm_id AND g.status='succeeded' AND json_extract(g.payload,'$.data') IS NULL)=?
		AND (? OR (json_type(payload,'$.data_disk_gb')='integer'
			AND json_extract(payload,'$.data_disk_gb')=0 AND json_extract(payload,'$.data_protected')=0))
		THEN 1 END), COALESCE(MIN(client_token),'') FROM operations c WHERE op_type='create' AND vm_id=?`,
		vm.Name, vm.VCPUs, vm.MemoryMB, vm.DiskGB, !retire || vm.DataProtected, vm.VmID).Scan(&count, &matching, &token)
	if err != nil {
		return "", err
	}
	if count != 1 || matching != 1 {
		return "", sgError(domain.CodeOwnership, "original project VM capacity unknown")
	}
	return token, nil
}

// BeginGrowDisk reserves quota, persists the native binding and fences the VM in
// one transaction. Only a newly committed intent authorizes a resize dispatch.
func (s *Store) BeginGrowDisk(vmID string, expectedVersion, sizeGB int, token, dataVolumeID string) (domain.Operation, bool, error) {
	var op domain.Operation
	if s.project == nil {
		return op, false, sgError(domain.CodePolicyDeny, "disk grow requires a project owner")
	}
	actor, err := projectTokenActor(token, s.project.Authority())
	if err != nil {
		return op, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		var original GrowDiskIntent
		if prior.OpType != domain.OpGrowDisk || prior.VmID != vmID || prior.ExpectedVmVersion == nil || *prior.ExpectedVmVersion != expectedVersion || json.Unmarshal([]byte(prior.Payload), &original) != nil || original.SizeGB != sizeGB || original.DataVolumeID() != dataVolumeID {
			return prior, true, sgError(domain.CodeConflict, "client token bound to a different disk grow intent")
		}
		return prior, true, nil
	}
	var pe *policy.Error
	if !errors.As(err, &pe) || pe.Code != domain.CodeNotFound {
		return op, false, err
	}
	vm, err := s.getVMLocked(vmID)
	if err != nil {
		return op, false, err
	}
	if vm.Version != expectedVersion {
		return op, false, sgError(domain.CodeOCC, "disk grow VM version differs")
	}
	if !strings.HasPrefix(vm.Name, "p-"+s.project.ID+"--") {
		return op, false, sgError(domain.CodeOwnership, "VM outside project namespace")
	}
	intent, err := s.projectGrowIntentLocked(vm, sizeGB, dataVolumeID)
	if err != nil {
		return op, false, err
	}
	if _, err := s.projectCreatedCapacityLocked(vm, false); err != nil {
		return op, false, err
	}
	usage, err := s.projectUsageLocked()
	if err != nil {
		return op, false, err
	}
	if int64(sizeGB-intent.FromGB) > usage.DiskLimit-usage.Disk {
		return op, false, sgError(domain.CodePolicyDeny, "insufficient project disk quota for increase")
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return op, false, err
	}
	now := time.Now().UnixNano()
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", now), OpType: domain.OpGrowDisk, VmID: vmID, Status: domain.OpRunning, Stage: GrowDiskPrepared, CreatedAt: float64(now) / 1e9, UpdatedAt: float64(now) / 1e9, ExpectedVmVersion: &expectedVersion, ClientToken: token, Payload: string(raw)}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, op.OperationID, op.OpType, vmID, op.Status, op.Stage, op.CreatedAt, op.UpdatedAt, expectedVersion, op.Payload, token); err != nil {
		return op, false, err
	}
	if err = s.claimVMOpLocked(vmID, op.OperationID, expectedVersion, nil); err != nil {
		return op, false, err
	}
	if err = s.rememberProjectBaseSchemaLocked(); err != nil {
		return op, false, err
	}
	schema := projectGrowDiskSchemaVersion
	if intent.Data {
		schema = projectGrowDataDiskSchemaVersion
	}
	if err = s.advanceProjectSchemaLocked(schema, false); err != nil {
		return op, false, err
	}
	if err = s.appendLiveAuditLocked(op.OperationID, "project_admission", map[string]string{"project_id": s.project.ID, "authority_sha256": s.project.Authority(), "actor": actor}); err != nil {
		return op, false, err
	}
	return op, false, s.sgCommitLocked()
}

// MarkGrowDiskDispatch records the last durable boundary before the native RPC.
// An uncertain write here permits observation only; it never authorizes a retry.
func (s *Store) MarkGrowDiskDispatch(opID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := s.db.Exec(`UPDATE operations SET stage=?, updated_at=?
		WHERE operation_id=? AND op_type=? AND status=? AND stage=? AND EXISTS(
		SELECT 1 FROM vms WHERE vms.vm_id=operations.vm_id AND vms.version=operations.expected_vm_version AND vms.fencing_op_id=operations.operation_id)`,
		GrowDiskDispatched, float64(time.Now().UnixNano())/1e9, opID, domain.OpGrowDisk, domain.OpRunning, GrowDiskPrepared)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sgError(domain.CodeConflict, "disk grow dispatch requires original prepared fence")
	}
	return nil
}

// CompleteGrowDisk records the observed target, or an explicitly verified
// unchanged preimage. The original VM binding and fence must still match.
func (s *Store) CompleteGrowDisk(opID string, abort bool) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if s.project == nil {
		return op, sgError(domain.CodePolicyDeny, "disk grow requires a project owner")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return op, err
	}
	if op.OpType != domain.OpGrowDisk || op.ExpectedVmVersion == nil || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, sgError(domain.CodeConflict, "disk grow outcome requires original active intent")
	}
	if (op.Stage == GrowDiskPrepared) != abort {
		return op, sgError(domain.CodeConflict, "disk grow observation conflicts with durable dispatch stage")
	}
	var original GrowDiskIntent
	if err := json.Unmarshal([]byte(op.Payload), &original); err != nil {
		return op, err
	}
	vm, err := s.getVMLocked(op.VmID)
	if err != nil {
		return op, err
	}
	binding, err := s.projectGrowIntentLocked(vm, original.SizeGB, original.DataVolumeID())
	if err != nil {
		return op, err
	}
	if vm.Version != *op.ExpectedVmVersion || binding != original {
		return op, sgError(domain.CodeOwnership, "disk grow VM binding changed")
	}
	observedSize := original.SizeGB
	op.Status, op.Stage = domain.OpSucceeded, "done"
	if abort {
		observedSize = original.FromGB
		op.Status, op.Stage = domain.OpResolved, "observed_no_cutover"
	}
	if !original.Data {
		vm.DiskGB = observedSize
	}
	payload, err := payloadJSON(vm)
	if err != nil {
		return op, err
	}
	res, err := s.db.Exec(`UPDATE vms SET payload=?,version=version+1,fencing_op_id=NULL WHERE vm_id=? AND version=? AND fencing_op_id=?`, payload, vm.VmID, vm.Version, opID)
	if err != nil {
		return op, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return op, err
	}
	if n != 1 {
		return op, sgError(domain.CodeConflict, "disk grow fence lost")
	}
	op.ErrorCode, op.ErrorMessage = "", ""
	op.UpdatedAt = float64(time.Now().UnixNano()) / 1e9
	if _, err := s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=NULL,error_message=NULL,updated_at=? WHERE operation_id=?`, op.Status, op.Stage, op.UpdatedAt, opID); err != nil {
		return op, err
	}
	sizeField := "disk_gb"
	if original.Data {
		sizeField = "data_disk_gb"
	}
	if err := s.appendLiveAuditLocked(opID, "grow_disk_observed", map[string]int{sizeField: observedSize}); err != nil {
		return op, err
	}
	return op, s.sgCommitLocked()
}
