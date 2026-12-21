package store

import (
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const BackupPolicyCompleted = "backup_policy_completed"

type policyCompletion struct {
	Schema        int       `json:"schema"`
	ReceiptSHA256 string    `json:"publication_receipt_sha256"`
	CompletedAt   time.Time `json:"completed_at"`
}

// Historical readback validates immutable journal association only. It grants
// no execution and never refreshes VerifiedAt or checks an obsolete VM owner.
func (s *Store) CompletedBackupPolicy(id string) (BackupPolicyPublicationProof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return BackupPolicyPublicationProof{}, err
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	return s.completedPolicyLocked(id)
}
func (s *Store) completedPolicyLocked(id string) (BackupPolicyPublicationProof, error) {
	var proof BackupPolicyPublicationProof
	op, err := s.getOperationLocked(id)
	if err != nil {
		return proof, err
	}
	slot, err := decodePolicySlot(op)
	if err != nil {
		return proof, err
	}
	if op.Status != domain.OpSucceeded || op.Stage != BackupPolicyCompleted {
		return proof, policySlotErr("policy slot not completed")
	}
	var intent BackupPolicyCheckpointIntent
	var attempt, source policyVerification
	var done policyCompletion
	for _, a := range []struct {
		event string
		out   any
	}{{BackupPolicyCheckpointPrepared, &intent}, {BackupPolicyPublicationVerifying, &attempt}, {BackupPolicySourcePublishing, &source}, {BackupPolicyPublicationRecorded, &proof}, {BackupPolicyCompleted, &done}} {
		if err = s.policyAuditLocked(id, a.event, a.out); err != nil {
			return proof, err
		}
	}
	key, _ := BackupPolicyCheckpointKey(slot)
	if intent.Slot != slot || intent.SlotOperationID != id || intent.Key != key || source.Schema != 1 || source.StartedAt.IsZero() || source.StartedAt.After(done.CompletedAt) || done.Schema != 1 || done.CompletedAt.Before(proof.VerifiedAt) || done.ReceiptSHA256 != proof.PublicationReceiptSHA256 {
		return proof, policySlotErr("completed slot journal differs")
	}
	return proof, validatePolicyPublication(proof, intent, attempt, done.CompletedAt)
}

// Complete exactly one owned attempt, after the executor's final physical-source
// check. No fence, VM, child, archive or receipt is changed/released here.
func (s *Store) CompleteBackupPolicy(id, owner string, now time.Time) (domain.Operation, error) {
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
	op, intent, err := s.policyPublicationIntentLocked(id, owner, now)
	if err != nil {
		return op, err
	}
	if op.Stage != BackupPolicyPublicationRecorded {
		return op, policySlotErr("fresh owned publication required")
	}
	var proof BackupPolicyPublicationProof
	var attempt, source policyVerification
	for _, a := range []struct {
		event string
		out   any
	}{{BackupPolicyPublicationRecorded, &proof}, {BackupPolicyPublicationVerifying, &attempt}, {BackupPolicySourcePublishing, &source}} {
		if err = s.policyAuditLocked(id, a.event, a.out); err != nil {
			return op, err
		}
	}
	if source.Schema != 1 || source.StartedAt.IsZero() || source.StartedAt.After(now) {
		return op, policySlotErr("owned source attempt absent")
	}
	if err = validatePolicyPublication(proof, intent, attempt, now); err != nil {
		return op, err
	}
	var incomplete int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE vm_id=? AND status IN ('pending','running','blocked')`, intent.Slot.VMID).Scan(&incomplete); err != nil {
		return op, err
	}
	if incomplete != 0 {
		return op, policySlotErr("VM work remains unresolved")
	}
	capture, _ := BackupPolicyCaptureToken(intent.Slot)
	stop, _ := BackupPolicyPowerToken(intent.Slot, domain.OpStop)
	start, _ := BackupPolicyPowerToken(intent.Slot, domain.OpStart)
	off, _ := BackupPolicyBootToken(intent.Slot, false)
	on, _ := BackupPolicyBootToken(intent.Slot, true)
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM vms WHERE fencing_op_id IN (SELECT operation_id FROM operations WHERE client_token IN (?,?,?,?,?))`, capture, stop, start, off, on).Scan(&incomplete); err != nil {
		return op, err
	}
	if incomplete != 0 {
		return op, policySlotErr("owned child claim remains on a VM")
	}
	raw, _ := json.Marshal(policyCompletion{1, proof.PublicationReceiptSHA256, now.UTC()})
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyCompleted, string(raw), stamp); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=? WHERE operation_id=?`, domain.OpSucceeded, BackupPolicyCompleted, stamp, id); err != nil {
		return op, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, err
	}
	committed = true
	op.Status, op.Stage, op.UpdatedAt = domain.OpSucceeded, BackupPolicyCompleted, stamp
	return op, nil
}
