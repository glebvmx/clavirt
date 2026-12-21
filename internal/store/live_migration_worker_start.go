package store

import (
	"encoding/hex"
	"encoding/json"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const LiveMigrationWorkerStartEvent = "live_migration_worker_start"

// A start witness consumes the one reserved invocation even if the process dies
// before the native call. It never grants a retry or proves a native outcome.
type LiveMigrationWorkerStart struct {
	OperationID   string    `json:"operation_id"`
	BindingSHA256 string    `json:"binding_sha256"`
	InputsSHA256  string    `json:"inputs_sha256"`
	WorkerID      string    `json:"worker_id"`
	StartedAt     time.Time `json:"started_at"`
}

func validLiveWorkerID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 16 && hex.EncodeToString(b) == id
}

func (s *Store) liveMigrationWorkerStartLocked(id string, b LiveMigrationBinding) (LiveMigrationWorkerStart, error) {
	var w LiveMigrationWorkerStart
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event=?`, id, LiveMigrationWorkerStartEvent).Scan(&count); err != nil {
		return w, err
	}
	if count != 1 {
		return w, sgError(domain.CodeUnknownState, "live worker start missing or ambiguous")
	}
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, id, LiveMigrationWorkerStartEvent).Scan(&raw); err != nil {
		return w, err
	}
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		return w, err
	}
	d, err := s.liveMigrationDispatchLocked(id, b)
	if err != nil {
		return w, err
	}
	if w.OperationID != id || w.BindingSHA256 != liveBindingHash(b) || w.InputsSHA256 != d.Spec.InputsSHA256 || !validLiveWorkerID(w.WorkerID) || w.StartedAt.Before(d.ReservedAt) || !w.StartedAt.Before(d.Deadline) || w.StartedAt.After(time.Now()) {
		return w, sgError(domain.CodeOwnership, "live worker start differs from original attempt")
	}
	return w, nil
}

// BeginLiveMigrationWorker must be called by the isolated worker while it holds
// the inherited owner lease. Replays always refuse, even for the same worker ID.
// No native operation may precede this commit; commit loss is not retry authority.
func (s *Store) BeginLiveMigrationWorker(id string, b LiveMigrationBinding, want LiveMigrationDispatch, workerID string) (LiveMigrationWorkerStart, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var w LiveMigrationWorkerStart
	if !validLiveWorkerID(workerID) {
		return w, sgError(domain.CodeUsage, "invalid live worker identity")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return w, err
	}
	defer s.db.Exec(`ROLLBACK`)
	d, err := s.checkLiveMigrationDispatchLocked(id, b)
	if err != nil {
		return w, err
	}
	if !reflect.DeepEqual(d, want) || !time.Now().Before(d.Deadline) {
		return w, sgError(domain.CodeUnknownState, "original live reservation changed or expired")
	}
	w = LiveMigrationWorkerStart{OperationID: id, BindingSHA256: d.BindingSHA256, InputsSHA256: d.Spec.InputsSHA256, WorkerID: workerID, StartedAt: time.Now().UTC()}
	raw, _ := json.Marshal(w)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, id, LiveMigrationWorkerStartEvent, string(raw), float64(w.StartedAt.UnixNano())/1e9); err != nil {
		return w, err
	}
	if err = s.commitLiveMigrationLocked(); err != nil {
		return LiveMigrationWorkerStart{}, err
	}
	return w, nil
}

// CheckLiveMigrationWorker guards the one already-started worker. It does not
// consume another reservation and refuses after worker exit or unknown history.
func (s *Store) CheckLiveMigrationWorker(id string, b LiveMigrationBinding, workerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.checkLiveMigrationBindingLocked(id, b)
	if err != nil {
		return err
	}
	if op.Status != domain.OpBlocked || op.Stage != LiveMigrationDispatched {
		return sgError(domain.CodeConflict, "original live dispatch no longer blocked")
	}
	if err = s.checkLiveMigrationVMFenceLocked(id, b); err != nil {
		return err
	}
	var cancelled int
	if err = s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event=?`, id, LiveMigrationCancelRequestEvent).Scan(&cancelled); err != nil {
		return err
	}
	if cancelled != 0 {
		return sgError(domain.CodeConflict, "original live cancellation requested; no new native dispatch")
	}
	var total, bindings, dispatches int
	if err = s.db.QueryRow(`SELECT count(*),COALESCE(sum(CASE WHEN event=? THEN 1 ELSE 0 END),0),COALESCE(sum(CASE WHEN event=? THEN 1 ELSE 0 END),0) FROM operation_audit WHERE operation_id=?`, LiveMigrationBindingEvent, LiveMigrationDispatchEvent, id).Scan(&total, &bindings, &dispatches); err != nil {
		return err
	}
	if total != 3 || bindings != 1 || dispatches != 1 {
		return sgError(domain.CodeUnknownState, "live worker has exit or unknown history")
	}
	w, err := s.liveMigrationWorkerStartLocked(id, b)
	if err != nil {
		return err
	}
	d, err := s.liveMigrationDispatchLocked(id, b)
	if err != nil {
		return err
	}
	if w.WorkerID != workerID || !time.Now().Before(d.Deadline) {
		return sgError(domain.CodeUnknownState, "original live worker changed or expired")
	}
	return nil
}
