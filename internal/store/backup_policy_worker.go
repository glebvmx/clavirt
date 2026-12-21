package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const BackupPolicyWorkerClaimed = "backup_policy_worker_claimed"
const BackupPolicyCaptureLinked = "backup_policy_capture_linked"
const BackupPolicyCaptureRecorded = "backup_policy_capture_recorded"

type policyWorker struct {
	Schema       int              `json:"schema"`
	Owner        string           `json:"owner_instance"`
	ClaimedAt    time.Time        `json:"claimed_at"`
	InitialState domain.VmState   `json:"initial_state"`
	VMName       string           `json:"vm_name"`
	OriginalVM   *domain.VmRecord `json:"original_vm,omitempty"`
}
type BackupPolicyCaptureLink struct {
	Schema  int           `json:"schema"`
	ChildID string        `json:"child_id"`
	Binding BackupBinding `json:"binding"`
}

func policySlotErr(message string) error {
	return &policy.Error{Code: domain.CodeOwnership, Message: message}
}

func (s *Store) policyAuditLocked(id, event string, out any) error {
	rows, err := s.db.Query(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id`, id, event)
	if err != nil {
		return err
	}
	defer rows.Close()
	var raw string
	count := 0
	for rows.Next() {
		count++
		if err = rows.Scan(&raw); err != nil {
			return err
		}
		if count > 1 {
			return policySlotErr("ambiguous slot proof")
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if count == 0 {
		return sql.ErrNoRows
	}
	return json.Unmarshal([]byte(raw), out)
}

func (s *Store) policyLeaseLocked(id, owner string, now time.Time) (domain.Operation, BackupPolicySlotIntent, error) {
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, BackupPolicySlotIntent{}, err
	}
	b, err := decodePolicySlot(op)
	if err != nil {
		return op, b, err
	}
	if !slotHash.MatchString(owner) || op.Status != domain.OpRunning || (op.Stage != BackupPolicyBootDisabled && op.Stage != BackupPolicyBootRestored && op.Stage != BackupPolicyWorkerClaimed && op.Stage != BackupPolicyCaptureLinked && op.Stage != BackupPolicyCaptureRecorded && op.Stage != BackupPolicyStopRecorded && op.Stage != BackupPolicyPowerRestored && op.Stage != BackupPolicyCheckpointPrepared && op.Stage != BackupPolicyPublicationVerifying && op.Stage != BackupPolicyPublicationRecorded) {
		return op, b, policySlotErr("slot has no current metadata worker")
	}
	var w policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &w); err != nil {
		return op, b, err
	}
	start, _ := time.Parse(time.RFC3339Nano, b.SlotStart)
	if !w.valid() || (w.InitialState != domain.VmActive && w.InitialState != domain.VmStopped) || w.VMName == "" || w.Owner != owner || now.Before(w.ClaimedAt) || !now.Before(w.ClaimedAt.Add(time.Duration(b.BudgetSeconds)*time.Second)) || !now.Before(start.Add(time.Duration(b.CadenceSeconds+b.BudgetSeconds)*time.Second)) {
		return op, b, policySlotErr("metadata worker identity/deadline differs")
	}
	return op, b, nil
}

// ClaimBackupPolicyWorker is a durable one-shot CAS, not host authorization.
// The caller is the protected executor instance; owner is its generated ID.
func (s *Store) ClaimBackupPolicyWorker(id, owner string, now time.Time) (domain.Operation, BackupPolicySlotIntent, error) {
	return s.claimBackupPolicyWorker(id, owner, now, "")
}

// Metadata-only opt-in for the imported active/normal-ON lineage. No execution
// grant or native observation is implied by this journal claim.
func (s *Store) ClaimBackupPolicyWorkerWithBoot(id, owner, xmlSHA256 string, now time.Time) (domain.Operation, BackupPolicySlotIntent, error) {
	if !slotHash.MatchString(xmlSHA256) {
		return domain.Operation{}, BackupPolicySlotIntent{}, policySlotErr("pinned boot XML required")
	}
	return s.claimBackupPolicyWorker(id, owner, now, xmlSHA256)
}

func (s *Store) claimBackupPolicyWorker(id, owner string, now time.Time, xmlSHA256 string) (domain.Operation, BackupPolicySlotIntent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	var b BackupPolicySlotIntent
	if !slotHash.MatchString(owner) {
		return op, b, policySlotErr("server worker instance required")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, b, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, b, err
	}
	b, err = decodePolicySlot(op)
	if err != nil {
		return op, b, err
	}
	if op.Status != domain.OpPending || op.Stage != BackupPolicySlotReserved {
		return op, b, &policy.Error{Code: domain.CodeConflict, Message: "slot worker already claimed or outcome unknown"}
	}
	start, _ := time.Parse(time.RFC3339Nano, b.SlotStart)
	if now.Before(start) || !now.Before(start.Add(time.Duration(b.CadenceSeconds+b.BudgetSeconds)*time.Second)) {
		return op, b, policySlotErr("slot worker window expired")
	}
	vm, fence, err := s.backupVMAndFenceLocked(b.VMID)
	if err != nil {
		return op, b, err
	}
	if vm.Name == "" || vm.VmID != b.VMID || vm.LibvirtUUID != b.VMUUID || vm.NodeID != b.SourceNode || vm.Version != b.ExpectedVersion || !vm.DataProtected || (vm.State != domain.VmStopped && vm.State != domain.VmActive) || fence != "" {
		return op, b, policySlotErr("slot source changed before worker claim")
	}
	w := policyWorker{Schema: 2, Owner: owner, ClaimedAt: now.UTC(), InitialState: vm.State, VMName: vm.Name}
	if xmlSHA256 != "" {
		if policyBootInventory(vm, xmlSHA256) != nil || vm.State != domain.VmActive {
			return op, b, policySlotErr("managed boot requires pinned enrolled active source")
		}
		w.Schema, w.OriginalVM = 3, &vm
	}

	raw, _ := json.Marshal(w)
	stamp := float64(now.UnixNano()) / 1e9
	result, err := s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=? WHERE operation_id=? AND status=? AND stage=?`, string(domain.OpRunning), BackupPolicyWorkerClaimed, stamp, id, string(domain.OpPending), BackupPolicySlotReserved)
	if err != nil {
		return op, b, err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return op, b, policySlotErr("slot worker CAS lost")
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyWorkerClaimed, string(raw), stamp); err != nil {
		return op, b, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, b, err
	}
	committed = true
	op.Status, op.Stage, op.UpdatedAt = domain.OpRunning, BackupPolicyWorkerClaimed, stamp
	return op, b, nil
}

func (s *Store) CheckBackupPolicyMetadataLease(id, owner string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _, err := s.policyLeaseLocked(id, owner, now)
	return err
}

func BackupPolicyCaptureToken(b BackupPolicySlotIntent) (string, error) {
	key, err := b.Key()
	if err != nil {
		return "", err
	}
	return "backup-policy:" + key + ":capture", nil
}

func (s *Store) policyCaptureLocked(slotID string, b BackupPolicySlotIntent, childID string) (domain.Operation, BackupBinding, error) {
	child, err := s.getOperationLocked(childID)
	if err != nil {
		return child, BackupBinding{}, err
	}
	var worker policyWorker
	if err = s.policyAuditLocked(slotID, BackupPolicyWorkerClaimed, &worker); err != nil {
		return child, BackupBinding{}, err
	}
	if child.CreatedAt < float64(worker.ClaimedAt.UnixNano())/1e9 {
		return child, BackupBinding{}, policySlotErr("child capture predates slot worker")
	}
	expected, err := s.policyCaptureVersionLocked(slotID, b, worker)
	if err != nil {
		return child, BackupBinding{}, err
	}
	token, _ := BackupPolicyCaptureToken(b)
	if child.OpType != domain.OpBackup || child.VmID != b.VMID || child.ClientToken != token || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != expected {
		return child, BackupBinding{}, policySlotErr("unrelated child capture")
	}
	binding, err := s.backupBindingLocked(childID)
	if err != nil {
		return child, binding, err
	}
	vm := binding.SourceVM
	if binding.HostUUID != b.SourceHost || vm.NodeID != b.SourceNode || vm.LibvirtUUID != b.VMUUID || vm.Name != worker.VMName || vm.Version != expected {
		return child, binding, policySlotErr("child source differs from slot intent")
	}
	fence := ""
	if child.Status == domain.OpRunning && child.Stage == BackupSourceClaimed {
		fence = childID
	} else if child.Status != domain.OpSucceeded || child.Stage != BackupCompleted {
		return child, binding, policySlotErr("child capture incomplete/unknown")
	}
	if err = s.checkBackupVMLocked(binding, fence); err != nil {
		return child, binding, err
	}
	return child, binding, nil
}

// AttachBackupPolicyCapture reads the actual deterministic child journal.
// No caller receipt/success flag, child execution or VM-claim change is accepted.
func (s *Store) AttachBackupPolicyCapture(id, owner, childID string, now time.Time) (BackupPolicyCaptureLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var link BackupPolicyCaptureLink
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return link, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	_, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return link, err
	}
	_, binding, err := s.policyCaptureLocked(id, b, childID)
	if err != nil {
		return link, err
	}
	link = BackupPolicyCaptureLink{1, childID, binding}
	var prior BackupPolicyCaptureLink
	err = s.policyAuditLocked(id, BackupPolicyCaptureLinked, &prior)
	if err == nil {
		if !backupSame(prior, link) {
			return link, policySlotErr("slot already linked to another child")
		}
		return prior, nil
	}
	if err != sql.ErrNoRows {
		return link, err
	}
	raw, _ := json.Marshal(link)
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyCaptureLinked, string(raw), stamp); err != nil {
		return link, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, BackupPolicyCaptureLinked, stamp, id); err != nil {
		return link, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return link, err
	}
	committed = true
	return link, nil
}

// RecordBackupPolicyCapture accepts only a linked succeeded backup_completed
// child with journal-validated prepared receipt. This is local capture proof,
// never a completed policy/protection/publication or a fresh execution grant.
func (s *Store) RecordBackupPolicyCapture(id, owner string, now time.Time) (BackupReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var receipt BackupReceipt
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return receipt, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	_, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return receipt, err
	}
	var link BackupPolicyCaptureLink
	if err = s.policyAuditLocked(id, BackupPolicyCaptureLinked, &link); err != nil {
		return receipt, err
	}
	child, binding, err := s.policyCaptureLocked(id, b, link.ChildID)
	if err != nil {
		return receipt, err
	}
	if link.Schema != 1 || !backupSame(link.Binding, binding) || child.Status != domain.OpSucceeded || child.Stage != BackupCompleted {
		return receipt, policySlotErr("linked capture has no terminal journal proof")
	}
	receipt, err = s.backupReceiptLocked(child.OperationID)
	if err != nil {
		return receipt, err
	}
	if receipt.Target.HostUUID != b.SourceHost || receipt.Target.NodeID != b.SourceNode {
		return receipt, policySlotErr("policy capture requires its local source archive")
	}
	var prior BackupReceipt
	err = s.policyAuditLocked(id, BackupPolicyCaptureRecorded, &prior)
	if err == nil {
		if !backupSame(prior, receipt) {
			return receipt, policySlotErr("capture outcome changed")
		}
		return prior, nil
	}
	if err != sql.ErrNoRows {
		return receipt, err
	}
	raw, _ := json.Marshal(receipt)
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyCaptureRecorded, string(raw), stamp); err != nil {
		return receipt, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, BackupPolicyCaptureRecorded, stamp, id); err != nil {
		return receipt, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return receipt, err
	}
	committed = true
	return receipt, nil
}
