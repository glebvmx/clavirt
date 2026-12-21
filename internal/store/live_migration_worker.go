package store

import (
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"time"
)

const LiveMigrationWorkerExitEvent = "live_migration_worker_exit"

type LiveMigrationWorkerExit struct {
	OperationID   string    `json:"operation_id"`
	BindingSHA256 string    `json:"binding_sha256"`
	InputsSHA256  string    `json:"inputs_sha256"`
	Outcome       string    `json:"outcome"`
	RecordedAt    time.Time `json:"recorded_at"`
}

// CheckLiveMigrationDispatch checks the original fenced authority/receipt only.
// It NEVER returns freshness or permission for a new native call.
func (s *Store) CheckLiveMigrationDispatch(id string, b LiveMigrationBinding) (LiveMigrationDispatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLiveMigrationDispatchLocked(id, b)
}

func (s *Store) checkLiveMigrationDispatchLocked(id string, b LiveMigrationBinding) (LiveMigrationDispatch, error) {
	op, err := s.checkLiveMigrationBindingLocked(id, b)
	if err != nil {
		return LiveMigrationDispatch{}, err
	}
	if op.Status != domain.OpBlocked || op.Stage != LiveMigrationDispatched {
		return LiveMigrationDispatch{}, sgError(domain.CodeConflict, "live dispatch is not blocked under its original attempt")
	}
	if err = s.checkLiveMigrationVMFenceLocked(id, b); err != nil {
		return LiveMigrationDispatch{}, err
	}
	var total, bindings, dispatches int
	if err = s.db.QueryRow(`SELECT count(*),COALESCE(sum(CASE WHEN event=? THEN 1 ELSE 0 END),0),COALESCE(sum(CASE WHEN event=? THEN 1 ELSE 0 END),0) FROM operation_audit WHERE operation_id=?`, LiveMigrationBindingEvent, LiveMigrationDispatchEvent, id).Scan(&total, &bindings, &dispatches); err != nil {
		return LiveMigrationDispatch{}, err
	}
	if total != 2 || bindings != 1 || dispatches != 1 {
		return LiveMigrationDispatch{}, sgError(domain.CodeUnknownState, "dispatch has returned or unknown history; reconcile instead of invoking")
	}
	return s.liveMigrationDispatchLocked(id, b)
}

// RecordLiveMigrationWorkerExit is a local RPC observation, NOT native success,
// cancellation, ownership commit or fence resolution. Error text is never stored.
// Both outcomes retain BLOCKED/source owner/version/fence and marker4.
func (s *Store) RecordLiveMigrationWorkerExit(id string, b LiveMigrationBinding, outcome string) (LiveMigrationWorkerExit, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result LiveMigrationWorkerExit
	if outcome != "rpc_returned" && outcome != "worker_failed_or_timed_out" {
		return result, sgError(domain.CodeUsage, "invalid live worker outcome")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return result, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.checkLiveMigrationBindingLocked(id, b)
	if err != nil {
		return result, err
	}
	dispatch, err := s.liveMigrationDispatchLocked(id, b)
	if err != nil {
		return result, err
	}
	var count int
	if err = s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event=?`, id, LiveMigrationWorkerExitEvent).Scan(&count); err != nil {
		return result, err
	}
	if count > 1 {
		return result, sgError(domain.CodeUnknownState, "live worker receipt ambiguous")
	}
	if count == 1 {
		var raw string
		if err = s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, id, LiveMigrationWorkerExitEvent).Scan(&raw); err != nil {
			return result, err
		}
		if err = json.Unmarshal([]byte(raw), &result); err != nil {
			return result, err
		}
		if result.OperationID != id || result.BindingSHA256 != liveBindingHash(b) || result.InputsSHA256 != dispatch.Spec.InputsSHA256 || result.Outcome != outcome || result.RecordedAt.Before(dispatch.ReservedAt) || result.RecordedAt.IsZero() || result.RecordedAt.After(time.Now()) {
			return result, sgError(domain.CodeOwnership, "live worker receipt differs from original attempt")
		}
		return result, nil
	}
	if op.Status != domain.OpBlocked || op.Stage != LiveMigrationDispatched {
		return result, sgError(domain.CodeConflict, "live worker has no original blocked dispatch")
	}
	if err = s.checkLiveMigrationVMFenceLocked(id, b); err != nil {
		return result, err
	}
	if _, _, err = s.checkLiveControlLocked(id, b); err != nil {
		return result, err
	}
	result = LiveMigrationWorkerExit{OperationID: id, BindingSHA256: liveBindingHash(b), InputsSHA256: dispatch.Spec.InputsSHA256, Outcome: outcome, RecordedAt: time.Now().UTC()}
	raw, _ := json.Marshal(result)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, id, LiveMigrationWorkerExitEvent, string(raw), float64(result.RecordedAt.UnixNano())/1e9); err != nil {
		return result, err
	}
	if err = s.commitLiveMigrationLocked(); err != nil {
		return result, fmt.Errorf("live worker receipt commit: %w", err)
	}
	return result, nil
}

func (s *Store) liveMigrationWorkerExitLocked(id string, b LiveMigrationBinding) (LiveMigrationWorkerExit, bool, error) {
	var x LiveMigrationWorkerExit
	found, err := s.liveAuditReadLocked(id, LiveMigrationWorkerExitEvent, &x)
	if err != nil || !found {
		return x, found, err
	}
	d, err := s.liveMigrationDispatchLocked(id, b)
	if err != nil {
		return x, false, err
	}
	if x.OperationID != id || x.BindingSHA256 != liveBindingHash(b) || x.InputsSHA256 != d.Spec.InputsSHA256 || (x.Outcome != "rpc_returned" && x.Outcome != "worker_failed_or_timed_out") || x.RecordedAt.Before(d.ReservedAt) || x.RecordedAt.After(time.Now()) {
		return x, false, sgError(domain.CodeUnknownState, "live worker exit differs")
	}
	return x, true, nil
}
func (s *Store) LiveMigrationWorkerExit(id string, b LiveMigrationBinding) (LiveMigrationWorkerExit, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.liveMigrationWorkerExitLocked(id, b)
}
