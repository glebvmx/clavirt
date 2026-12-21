package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

const RestoreRecoveryTargetEvent = "restore_recovery_target_staged"

func (s *Store) recoveryTargetLocked(id string) (RestoreTargetReceipt, error) {
	var r RestoreTargetReceipt
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreRecoveryTargetEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	p, err := s.restoreRecoveryPlanLocked(id)
	if err != nil {
		return r, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return r, err
	}
	a, err := s.recoveryInputsLocked(id)
	if err != nil {
		return r, err
	}
	return r, r.ValidateRecovery(id, p, b, a.Artifacts)
}
func (s *Store) RecoveryTarget(id string) (RestoreTargetReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryTargetLocked(id)
}

// Persists only sealed private candidate metadata; no target-host or ownership
// readiness claim. Source owner/version/resources and blocked fence stay intact.
func (s *Store) PrepareRecoveryTarget(id string, p RestoreRecoveryPlan, r RestoreTargetReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkRecoveryPlanLocked(id, p); err != nil {
		return err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return err
	}
	a, err := s.recoveryInputsLocked(id)
	if err != nil {
		return err
	}
	if err = r.ValidateRecovery(id, p, b, a.Artifacts); err != nil {
		return err
	}
	prior, err := s.recoveryTargetLocked(id)
	if err == nil {
		if !backupSame(prior, r) {
			return restoreError("recovery candidate cannot be replaced")
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	raw, _ := json.Marshal(r)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RestoreRecoveryTargetEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	done = true
	return nil
}
