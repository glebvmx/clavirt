package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const BackupPolicyPublicationVerifying = "backup_policy_publication_verifying"
const BackupPolicyPublicationRecorded = "backup_policy_publication_recorded"
const BackupPolicyVerificationFailed = "backup_policy_verification_failed"

// Produced only by a trusted private verifier. No public DTO accepts this proof.
// Receipt adoption is historical evidence, not policy completion or an IO grant.
type BackupPolicyPublicationProof struct {
	Schema                   int                          `json:"schema"`
	Intent                   BackupPolicyCheckpointIntent `json:"intent"`
	SourceBindingSHA256      string                       `json:"source_binding_sha256"`
	SnapshotSHA256           string                       `json:"snapshot_sha256"`
	SnapshotBytes            int64                        `json:"snapshot_bytes"`
	TargetHost               string                       `json:"target_host"`
	PublicationKeySHA256     string                       `json:"publication_key_sha256"`
	PublicationReceiptSHA256 string                       `json:"publication_receipt_sha256"`
	VMCapturedAt             time.Time                    `json:"vm_captured_at"`
	SnapshotStartedAt        time.Time                    `json:"snapshot_started_at"`
	PublishedAt              time.Time                    `json:"published_at"`
	VerifiedAt               time.Time                    `json:"verified_at"`
}
type policyVerification struct {
	Schema    int       `json:"schema"`
	StartedAt time.Time `json:"started_at"`
}

func BackupPolicyPublicationKey(b BackupPolicySlotIntent) (string, error) {
	key, err := b.Key()
	if err != nil {
		return "", err
	}
	return "backup-policy:" + key + ":publication", nil
}

func (s *Store) policyPublicationIntentLocked(id, owner string, now time.Time) (domain.Operation, BackupPolicyCheckpointIntent, error) {
	op, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return op, BackupPolicyCheckpointIntent{}, err
	}
	intent, err := s.policyCheckpointIntentLocked(id, b, op)
	if err != nil {
		return op, intent, err
	}
	var recorded BackupPolicyCheckpointIntent
	if err = s.policyAuditLocked(id, BackupPolicyCheckpointPrepared, &recorded); err != nil {
		return op, intent, err
	}
	if !backupSame(recorded, intent) {
		return op, intent, policySlotErr("publication checkpoint intent differs")
	}
	return op, intent, nil
}

// The one-shot attempt is durable BEFORE verifier IO. An unresolved attempt is
// never silently restarted, even by the same metadata owner.
func (s *Store) BeginBackupPolicyPublicationVerification(id, owner string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, _, err := s.policyPublicationIntentLocked(id, owner, now)
	if err != nil {
		return err
	}
	if op.Stage != BackupPolicyCheckpointPrepared {
		return policySlotErr("verification already attempted; explicit outcome readback required")
	}
	var prior policyVerification
	if err = s.policyAuditLocked(id, BackupPolicyPublicationVerifying, &prior); err != sql.ErrNoRows {
		if err != nil {
			return err
		}
		return policySlotErr("verification intent already exists")
	}
	raw, _ := json.Marshal(policyVerification{1, now.UTC()})
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyPublicationVerifying, string(raw), stamp); err != nil {
		return err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, BackupPolicyPublicationVerifying, stamp, id); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) BackupPolicyPublication(id string) (BackupPolicyPublicationProof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var proof BackupPolicyPublicationProof
	err := s.policyAuditLocked(id, BackupPolicyPublicationRecorded, &proof)
	return proof, err
}

func validatePolicyPublication(proof BackupPolicyPublicationProof, intent BackupPolicyCheckpointIntent, attempt policyVerification, now time.Time) error {
	key, _ := BackupPolicyPublicationKey(intent.Slot)
	sum := sha256.Sum256([]byte(key))
	if proof.Schema != 1 || !backupSame(proof.Intent, intent) || proof.TargetHost != intent.Slot.TargetHost || proof.TargetHost == intent.Slot.SourceHost || proof.PublicationKeySHA256 != hex.EncodeToString(sum[:]) || proof.SnapshotBytes <= 0 || proof.SnapshotBytes > 128<<30 || !backupHash.MatchString(proof.SourceBindingSHA256) || !backupHash.MatchString(proof.SnapshotSHA256) || !backupHash.MatchString(proof.PublicationReceiptSHA256) {
		return policySlotErr("publication proof slot/source/checkpoint/target differs")
	}
	if attempt.Schema != 1 || proof.VMCapturedAt.IsZero() || proof.SnapshotStartedAt.Before(proof.VMCapturedAt) || proof.PublishedAt.Before(proof.SnapshotStartedAt) || proof.VerifiedAt.Before(proof.PublishedAt) || proof.VerifiedAt.Before(attempt.StartedAt) || proof.VerifiedAt.After(now) {
		return policySlotErr("publication proof age/verification attempt differs")
	}
	return nil
}

func (s *Store) RecordBackupPolicyPublication(id, owner string, proof BackupPolicyPublicationProof, now time.Time) (BackupPolicyPublicationProof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return proof, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, intent, err := s.policyPublicationIntentLocked(id, owner, now)
	if err != nil {
		return proof, err
	}
	if op.Stage != BackupPolicyPublicationVerifying && op.Stage != BackupPolicyPublicationRecorded {
		return proof, policySlotErr("no owned verification attempt")
	}
	var attempt policyVerification
	if err = s.policyAuditLocked(id, BackupPolicyPublicationVerifying, &attempt); err != nil {
		return proof, err
	}
	if err = validatePolicyPublication(proof, intent, attempt, now); err != nil {
		return proof, err
	}
	var prior BackupPolicyPublicationProof
	err = s.policyAuditLocked(id, BackupPolicyPublicationRecorded, &prior)
	if err == nil {
		if !backupSame(prior, proof) {
			return proof, policySlotErr("publication outcome is immutable")
		}
		return prior, nil
	}
	if err != sql.ErrNoRows {
		return proof, err
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return proof, err
	}
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyPublicationRecorded, string(raw), stamp); err != nil {
		return proof, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, BackupPolicyPublicationRecorded, stamp, id); err != nil {
		return proof, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return proof, err
	}
	committed = true
	return proof, nil
}

// Safe bounded reason codes only; no verifier stderr, paths or credentials.
// Blocking is allowed after deadline/cancellation, but only the original owner
// can record its failure. It never releases VM claims or erases a recorded proof.
func (s *Store) FailBackupPolicyVerification(id, owner, reason string, now time.Time) error {
	switch reason {
	case "source_identity", "open", "verify", "close", "lease_or_source_changed", "commit":
	default:
		return policySlotErr("bounded verification failure reason required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	if _, err = decodePolicySlot(op); err != nil {
		return err
	}
	var worker policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &worker); err != nil {
		return err
	}
	if !worker.valid() || worker.Owner != owner {
		return policySlotErr("verification failure owner differs")
	}
	if op.Status == domain.OpBlocked {
		return nil
	}
	if op.Status != domain.OpRunning {
		return policySlotErr("verification parent is not running")
	}
	payload, _ := json.Marshal(map[string]any{"schema": 1, "reason": reason, "previous_stage": op.Stage, "vm_fence_released": false, "policy_completed": false, "execution_granted": false})
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyVerificationFailed, string(payload), stamp); err != nil {
		return err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=?,error_message=?,updated_at=? WHERE operation_id=?`, string(domain.OpBlocked), BackupPolicySlotUnknown, string(domain.CodeUnknownState), "policy verification unresolved: "+reason, stamp, id); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	committed = true
	return nil
}
