package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

const BackupPolicySourcePublishing = "backup_policy_source_publishing"

// BeginBackupPolicySourcePublication freezes a one-shot attempt BEFORE source
// snapshot/transport IO. Keep checkpoint_prepared so its consistent CP snapshot
// contains the actual prepared intent. Unknown attempts never renew this marker.
func (s *Store) BeginBackupPolicySourcePublication(id, owner string, now time.Time) error {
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
		return policySlotErr("source publication phase already passed")
	}
	var prior policyVerification
	if err = s.policyAuditLocked(id, BackupPolicySourcePublishing, &prior); err != sql.ErrNoRows {
		if err != nil {
			return err
		}
		return policySlotErr("source publication already attempted; readback required")
	}
	raw, _ := json.Marshal(policyVerification{1, now.UTC()})
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicySourcePublishing, string(raw), stamp); err != nil {
		return err
	}
	if _, err = s.db.Exec(`UPDATE operations SET updated_at=? WHERE operation_id=?`, stamp, id); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	committed = true
	return nil
}
