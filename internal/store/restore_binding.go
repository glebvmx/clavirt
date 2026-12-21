package store

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const RestoreSourceClaimed = "restore_source_claimed"
const RestoreBindingEvent = "restore_source_binding"

// RestoreBinding selects a journal-completed historical backup and separately
// binds the CURRENT stopped owner. Neither a manifest nor a file receipt is a
// source fence, target definition proof or permission to change ownership.
type RestoreBinding struct {
	Schema            int           `json:"schema"`
	CurrentOwner      BackupBinding `json:"current_owner"`
	BackupOperationID string        `json:"backup_operation_id"`
	CapturedSource    BackupBinding `json:"captured_source"`
	Archive           BackupReceipt `json:"archive"`
}

func (b RestoreBinding) Validate() error {
	if err := b.CurrentOwner.Validate(); err != nil {
		return err
	}
	if err := b.CapturedSource.Validate(); err != nil {
		return err
	}
	if err := b.Archive.validate(b.BackupOperationID, b.CapturedSource); err != nil {
		return err
	}
	current, captured := b.CurrentOwner.SourceVM, b.CapturedSource.SourceVM
	if b.Schema != 1 || b.BackupOperationID == "" || current.VmID != captured.VmID || current.LibvirtUUID != captured.LibvirtUUID || current.Version < captured.Version {
		return restoreError("restore archive differs from current VM identity/history")
	}
	return nil
}

func restoreError(message string) error {
	return &policy.Error{Code: domain.CodeOwnership, Message: message}
}

func restoreIntent(vmID string, version int, backupID string) string {
	raw, _ := json.Marshal(struct {
		VMID     string `json:"vm_id"`
		Version  int    `json:"expected_version"`
		BackupID string `json:"backup_operation_id"`
	}{vmID, version, backupID})
	return string(raw)
}

func (s *Store) restoreBindingLocked(opID string) (RestoreBinding, error) {
	var b RestoreBinding
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, RestoreBindingEvent).Scan(&raw); err != nil {
		return b, err
	}
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return b, err
	}
	return b, b.Validate()
}
func (s *Store) RestoreBinding(opID string) (RestoreBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreBindingLocked(opID)
}

func (s *Store) completedRestoreArchiveLocked(id string) (BackupBinding, BackupReceipt, error) {
	var b BackupBinding
	var r BackupReceipt
	op, err := s.getOperationLocked(id)
	if err != nil {
		return b, r, err
	}
	if op.OpType != domain.OpBackup || op.Status != domain.OpSucceeded || op.Stage != BackupCompleted {
		return b, r, restoreError("restore requires a journal-completed cold backup")
	}
	b, err = s.backupBindingLocked(id)
	if err != nil {
		return b, r, err
	}
	r, err = s.backupReceiptLocked(id)
	if err != nil {
		return b, r, err
	}
	target, err := s.backupTargetLocked(id)
	if err != nil {
		return b, r, err
	}
	var raw string
	if err = s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, BackupCompletedEvent).Scan(&raw); err != nil {
		return b, r, err
	}
	var terminal BackupReceipt
	if err = json.Unmarshal([]byte(raw), &terminal); err != nil {
		return b, r, err
	}
	if op.VmID != b.SourceVM.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != b.SourceVM.Version || op.Payload != backupRequest(b.SourceVM.VmID, b.SourceVM.Version) || !backupSame(r.Target, target) || !backupSame(r, terminal) {
		return b, r, restoreError("restore backup terminal receipt/intent differs")
	}
	return b, r, nil
}

func backupRequest(vmID string, version int) string {
	raw, _ := json.Marshal(struct {
		VMID    string `json:"vm_id"`
		Version int    `json:"expected_version"`
	}{vmID, version})
	return string(raw)
}

// AdmitColdRestore performs ONLY journal admission: intent, historical archive
// identity, current full owner tuple and VM fence in one transaction. No host or
// filesystem callbacks. This internal primitive has no HTTP/CLI/live wiring.
func (s *Store) AdmitColdRestore(token, vmID string, version int, backupID, ownerNode, ownerHost string) (domain.Operation, RestoreBinding, bool, error) {
	return s.admitColdRestore(token, vmID, version, backupID, ownerNode, ownerHost, nil)
}

func (s *Store) admitColdRestore(token, vmID string, version int, backupID, ownerNode, ownerHost string, recovery *RestoreRecoveryDestination) (domain.Operation, RestoreBinding, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	var b RestoreBinding
	if token == "" || vmID == "" || version < 1 || backupID == "" {
		return op, b, false, &policy.Error{Code: domain.CodeUsage, Message: "restore VM/version/backup/idempotency key required"}
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, b, false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	request := recoveryRestoreIntent(vmID, version, backupID, recovery)
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		if err = matchExistingOp(prior, domain.OpColdRestore, vmID, request); err != nil {
			return prior, b, true, err
		}
		b, err = s.restoreBindingLocked(prior.OperationID)
		if err == nil && recovery != nil {
			_, err = s.restoreRecoveryPlanLocked(prior.OperationID)
		}
		return prior, b, true, err // historical replay never authorizes another worker
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, b, false, err
	}
	if err := s.requireNoIPReservationLocked(vmID); err != nil {
		return op, b, false, err
	}
	vm, fence, err := s.backupVMAndFenceLocked(vmID)
	if err != nil {
		return op, b, false, err
	}
	if vm.Version != version {
		return op, b, false, &policy.Error{Code: domain.CodeOCC, Message: "restore current version differs"}
	}
	if vm.NodeID != ownerNode {
		return op, b, false, restoreError("restore owner node differs")
	}
	captured, receipt, err := s.completedRestoreArchiveLocked(backupID)
	if err != nil {
		return op, b, false, err
	}
	b = RestoreBinding{Schema: 1, CurrentOwner: BackupBinding{Schema: 1, HostUUID: ownerHost, SourceVM: vm}, BackupOperationID: backupID, CapturedSource: captured, Archive: receipt}
	if err = b.Validate(); err != nil {
		return op, b, false, err
	}
	if recovery != nil {
		if err = recovery.validate(b); err != nil {
			return op, b, false, err
		}
	}
	var busy int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE vm_id=? AND status IN (?,?,?)`, vmID, string(domain.OpPending), string(domain.OpRunning), string(domain.OpBlocked)).Scan(&busy); err != nil {
		return op, b, false, err
	}
	if fence != "" || busy != 0 {
		return op, b, false, &policy.Error{Code: domain.CodeConflict, Message: "restore owner fenced or has incomplete work"}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: domain.OpColdRestore, VmID: vmID, Status: domain.OpRunning, Stage: RestoreSourceClaimed, ExpectedVmVersion: &version, ClientToken: token, Payload: request, CreatedAt: now, UpdatedAt: now}
	if recovery != nil {
		op.Status = domain.OpBlocked
		op.Stage = RestoreRecoveryBound
	}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token) VALUES(?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), vmID, string(op.Status), op.Stage, now, now, version, request, token); err != nil {
		return op, b, false, err
	}
	raw, _ := json.Marshal(b)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, op.OperationID, RestoreBindingEvent, string(raw), now); err != nil {
		return op, b, false, err
	}
	if recovery != nil {
		plan := RestoreRecoveryPlan{Schema: 1, OperationID: op.OperationID, BindingSHA256: restoreRecoveryBindingHash(b), Destination: *recovery}
		raw, _ := json.Marshal(plan)
		if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, op.OperationID, RestoreRecoveryPlanEvent, string(raw), now); err != nil {
			return op, b, false, err
		}
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, op.OperationID, vmID); err != nil {
		return op, b, false, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, b, false, err
	}
	committed = true
	return op, b, false, nil
}

func (s *Store) checkRestoreClaimLocked(opID string, want RestoreBinding, status domain.OpStatus) error {
	return s.checkRestoreOwnerLocked(opID, want, status, RestoreSourceClaimed)
}
func (s *Store) checkRestoreOwnerLocked(opID string, want RestoreBinding, status domain.OpStatus, stage string) error {
	b, err := s.restoreBindingLocked(opID)
	if err != nil {
		return err
	}
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return err
	}
	vm := b.CurrentOwner.SourceVM
	if !backupSame(b, want) || op.OpType != domain.OpColdRestore || op.Status != status || op.Stage != stage || op.VmID != vm.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version || op.Payload != restoreIntent(vm.VmID, vm.Version, b.BackupOperationID) {
		return restoreError("restore claim or immutable intent differs")
	}
	captured, receipt, err := s.completedRestoreArchiveLocked(b.BackupOperationID)
	if err != nil {
		return err
	}
	if !backupSame(captured, b.CapturedSource) || !backupSame(receipt, b.Archive) {
		return restoreError("selected restore archive changed")
	}
	return s.checkBackupVMLocked(b.CurrentOwner, opID)
}

// A valid claim still needs an executor live lease and fresh native cold/fencing
// and archive/target proofs. It cannot define, promote, start or release anything.
func (s *Store) CheckRestoreClaim(opID string, want RestoreBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	return s.checkRestoreClaimLocked(opID, want, domain.OpRunning)
}

func (s *Store) BlockColdRestore(opID string) (domain.Operation, error) {
	return s.transitionColdRestore(opID, nil)
}
func (s *Store) ResumeColdRestore(opID string, want RestoreBinding) (domain.Operation, error) {
	return s.transitionColdRestore(opID, &want)
}
func (s *Store) transitionColdRestore(opID string, want *RestoreBinding) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return op, err
	}
	if op.OpType != domain.OpColdRestore || (op.Stage != RestoreSourceClaimed && !(want == nil && op.Stage == RestoreResolving)) {
		return op, restoreError("not a restore source claim")
	}
	if want == nil && op.Status == domain.OpBlocked {
		return op, nil
	}
	expected, next, event := domain.OpRunning, domain.OpBlocked, "restore_orphan_blocked"
	code, message := string(domain.CodeUnknownState), "restore owner disappeared; fence retained; no promotion"
	if want != nil {
		expected, next, event, code, message = domain.OpBlocked, domain.OpRunning, "restore_claim_resumed", "", ""
		if err = s.checkRestoreClaimLocked(opID, *want, domain.OpBlocked); err != nil {
			return op, err
		}
	}
	if op.Status != expected {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "restore claim not resumable"}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,error_code=?,error_message=?,updated_at=? WHERE operation_id=?`, string(next), nullStr(code), nullStr(message), now, opID); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, opID, event, `{}`, now); err != nil {
		return op, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, err
	}
	committed = true
	return s.getOperationLocked(opID)
}
