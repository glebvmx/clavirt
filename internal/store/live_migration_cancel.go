package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const LiveMigrationCancelRequestEvent = "live_migration_cancel_request"
const LiveMigrationAbortDispatchEvent = "live_migration_abort_dispatch"
const LiveMigrationAbortStartEvent = "live_migration_abort_start"
const LiveMigrationAbortExitEvent = "live_migration_abort_exit"
const LiveMigrationResolutionEvent = "live_migration_resolution"

type LiveMigrationCancelRequest struct {
	OperationID   string    `json:"operation_id"`
	BindingSHA256 string    `json:"binding_sha256"`
	InputsSHA256  string    `json:"inputs_sha256"`
	KeySHA256     string    `json:"key_sha256"`
	RequestedAt   time.Time `json:"requested_at"`
}
type LiveMigrationAbortDispatch struct {
	Profile       json.RawMessage `json:"profile"`
	ProfileSHA256 string          `json:"profile_sha256"`
	OperationID   string          `json:"operation_id"`
	BindingSHA256 string          `json:"binding_sha256"`
	InputsSHA256  string          `json:"inputs_sha256"`
	ReservedAt    time.Time       `json:"reserved_at"`
	Deadline      time.Time       `json:"deadline"`
}
type liveMigrationAbortStart struct {
	WorkerID string                     `json:"worker_id"`
	Dispatch LiveMigrationAbortDispatch `json:"dispatch"`
}
type liveMigrationAbortExit struct {
	OperationID   string    `json:"operation_id"`
	BindingSHA256 string    `json:"binding_sha256"`
	Outcome       string    `json:"outcome"`
	RecordedAt    time.Time `json:"recorded_at"`
}

func (s *Store) liveAuditReadLocked(id, event string, out any) (bool, error) {
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event=?`, id, event).Scan(&count); err != nil {
		return false, err
	}
	if count == 0 {
		return false, nil
	}
	if count != 1 {
		return false, sgError(domain.CodeUnknownState, "ambiguous live operation history")
	}
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, id, event).Scan(&raw); err != nil {
		return false, err
	}
	if err := json.Unmarshal([]byte(raw), out); err != nil {
		return false, sgError(domain.CodeUnknownState, "invalid live operation history")
	}
	return true, nil
}
func (s *Store) liveControlHistoryLocked(id string) (map[string]int, error) {
	rows, err := s.db.Query(`SELECT event,count(*) FROM operation_audit WHERE operation_id=? GROUP BY event`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var event string
		var n int
		if err = rows.Scan(&event, &n); err != nil {
			return nil, err
		}
		switch event {
		case LiveMigrationBindingEvent, LiveMigrationDispatchEvent, LiveMigrationWorkerStartEvent, LiveMigrationWorkerExitEvent, LiveMigrationCancelRequestEvent, LiveMigrationAbortDispatchEvent, LiveMigrationAbortStartEvent, LiveMigrationAbortExitEvent, LiveMigrationResolutionEvent:
		default:
			return nil, sgError(domain.CodeUnknownState, "unknown live operation history")
		}
		if n != 1 {
			return nil, sgError(domain.CodeUnknownState, "ambiguous live operation history")
		}
		counts[event] = n
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if counts[LiveMigrationBindingEvent] != 1 || counts[LiveMigrationDispatchEvent] != 1 {
		return nil, sgError(domain.CodeUnknownState, "original live dispatch missing")
	}
	return counts, nil
}
func (s *Store) liveCancelRequestLocked(id string, b LiveMigrationBinding) (LiveMigrationCancelRequest, bool, error) {
	var c LiveMigrationCancelRequest
	found, err := s.liveAuditReadLocked(id, LiveMigrationCancelRequestEvent, &c)
	if err != nil || !found {
		return c, found, err
	}
	d, err := s.liveMigrationDispatchLocked(id, b)
	if err != nil {
		return c, false, err
	}
	if c.OperationID != id || c.BindingSHA256 != liveBindingHash(b) || c.InputsSHA256 != d.Spec.InputsSHA256 || !migrationSHA(c.KeySHA256, 32) || c.RequestedAt.Before(d.ReservedAt) || c.RequestedAt.After(time.Now()) {
		return c, false, sgError(domain.CodeOwnership, "live cancellation differs from original attempt")
	}
	return c, true, nil
}
func (s *Store) liveAbortDispatchLocked(id string, b LiveMigrationBinding) (LiveMigrationAbortDispatch, bool, error) {
	var c LiveMigrationAbortDispatch
	found, err := s.liveAuditReadLocked(id, LiveMigrationAbortDispatchEvent, &c)
	if err != nil || !found {
		return c, found, err
	}
	request, ok, err := s.liveCancelRequestLocked(id, b)
	if err != nil || !ok {
		return c, false, sgError(domain.CodeUnknownState, "original live cancellation missing")
	}
	raw, marshalErr := json.Marshal(c.Profile)
	sum := sha256.Sum256(c.Profile)
	if marshalErr != nil || len(c.Profile) < 2 || len(c.Profile) > 64<<10 || string(raw) != string(c.Profile) || c.ProfileSHA256 != hex.EncodeToString(sum[:]) {
		return c, false, sgError(domain.CodeUnknownState, "live abort profile differs")
	}
	if c.OperationID != id || c.BindingSHA256 != liveBindingHash(b) || c.InputsSHA256 != request.InputsSHA256 || c.ReservedAt.Before(request.RequestedAt) || c.ReservedAt.After(time.Now()) || !c.Deadline.Equal(c.ReservedAt.Add(30*time.Second)) {
		return c, false, sgError(domain.CodeOwnership, "live abort dispatch differs")
	}
	return c, true, nil
}
func (s *Store) checkLiveControlLocked(id string, b LiveMigrationBinding) (domain.Operation, map[string]int, error) {
	op, err := s.checkLiveMigrationBindingLocked(id, b)
	if err != nil {
		return op, nil, err
	}
	if op.Status != domain.OpBlocked || op.Stage != LiveMigrationDispatched {
		return op, nil, sgError(domain.CodeConflict, "original live dispatch is not blocked")
	}
	if err = s.checkLiveMigrationVMFenceLocked(id, b); err != nil {
		return op, nil, err
	}
	counts, err := s.liveControlHistoryLocked(id)
	if err != nil {
		return op, nil, err
	}
	if counts[LiveMigrationResolutionEvent] != 0 {
		return op, nil, sgError(domain.CodeUnknownState, "live resolution history/stage differs")
	}
	if counts[LiveMigrationWorkerStartEvent] != 0 {
		if _, err = s.liveMigrationWorkerStartLocked(id, b); err != nil {
			return op, nil, err
		}
	}
	if counts[LiveMigrationWorkerExitEvent] != 0 {
		if _, _, err = s.liveMigrationWorkerExitLocked(id, b); err != nil {
			return op, nil, err
		}
	}
	if counts[LiveMigrationCancelRequestEvent] != 0 {
		if _, _, err = s.liveCancelRequestLocked(id, b); err != nil {
			return op, nil, err
		}
	}
	if counts[LiveMigrationAbortDispatchEvent] != 0 {
		if counts[LiveMigrationWorkerStartEvent] != 1 {
			return op, nil, sgError(domain.CodeUnknownState, "original migration start missing for abort")
		}
		if _, _, err = s.liveAbortDispatchLocked(id, b); err != nil {
			return op, nil, err
		}
	}
	if counts[LiveMigrationAbortStartEvent] != 0 {
		var w liveMigrationAbortStart
		_, err = s.liveAuditReadLocked(id, LiveMigrationAbortStartEvent, &w)
		if err != nil {
			return op, nil, err
		}
		d, ok, err := s.liveAbortDispatchLocked(id, b)
		if err != nil || !ok || !reflect.DeepEqual(d, w.Dispatch) || !validLiveWorkerID(w.WorkerID) {
			return op, nil, sgError(domain.CodeUnknownState, "live abort start differs")
		}
	}
	if counts[LiveMigrationAbortExitEvent] != 0 {
		var x liveMigrationAbortExit
		_, err = s.liveAuditReadLocked(id, LiveMigrationAbortExitEvent, &x)
		if err != nil {
			return op, nil, err
		}
		d, ok, err := s.liveAbortDispatchLocked(id, b)
		if err != nil || !ok || x.OperationID != id || x.BindingSHA256 != liveBindingHash(b) || (x.Outcome != "rpc_returned" && x.Outcome != "worker_failed_or_timed_out") || (x.Outcome == "rpc_returned" && counts[LiveMigrationAbortStartEvent] != 1) || x.RecordedAt.Before(d.ReservedAt) || x.RecordedAt.After(time.Now()) {
			return op, nil, sgError(domain.CodeUnknownState, "live abort exit differs")
		}
	}
	return op, counts, nil
}
func (s *Store) appendLiveAuditLocked(id, event string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, id, event, string(raw), float64(time.Now().UnixNano())/1e9)
	return err
}

// Cancellation is part of the original attempt, never a replacement migration.
// It stops a not-yet-dispatched worker guard. It does not prove AbortJob or a
// terminal outcome; native migration may already be beyond the final guard.
func (s *Store) RequestLiveMigrationCancel(id string, b LiveMigrationBinding, key string) (LiveMigrationCancelRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out LiveMigrationCancelRequest
	if strings.TrimSpace(key) == "" || len(key) > 256 {
		return out, sgError(domain.CodeUsage, "bounded cancellation idempotency key required")
	}
	sum := sha256.Sum256([]byte(key))
	hash := hex.EncodeToString(sum[:])
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return out, err
	}
	defer s.db.Exec(`ROLLBACK`)
	if _, _, err := s.checkLiveControlLocked(id, b); err != nil {
		return out, err
	}
	old, found, err := s.liveCancelRequestLocked(id, b)
	if err != nil {
		return out, err
	}
	if found {
		if old.KeySHA256 != hash {
			return out, sgError(domain.CodeConflict, "original cancellation already requested")
		}
		return old, nil
	}
	d, err := s.liveMigrationDispatchLocked(id, b)
	if err != nil {
		return out, err
	}
	out = LiveMigrationCancelRequest{id, liveBindingHash(b), d.Spec.InputsSHA256, hash, time.Now().UTC()}
	if err = s.appendLiveAuditLocked(id, LiveMigrationCancelRequestEvent, out); err != nil {
		return LiveMigrationCancelRequest{}, err
	}
	if err = s.commitLiveMigrationLocked(); err != nil {
		return LiveMigrationCancelRequest{}, err
	}
	return out, nil
}

// Reserve only after a fresh native observation of the original source job.
// An existing receipt NEVER grants a second AbortJob, including after expiry.
func (s *Store) ReserveLiveMigrationAbort(id string, b LiveMigrationBinding, profile json.RawMessage) (LiveMigrationAbortDispatch, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out LiveMigrationAbortDispatch
	raw, marshalErr := json.Marshal(profile)
	if marshalErr != nil || len(profile) < 2 || len(profile) > 64<<10 || string(raw) != string(profile) {
		return out, false, sgError(domain.CodeUsage, "canonical bounded abort profile required")
	}
	sum := sha256.Sum256(profile)
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return out, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	_, counts, err := s.checkLiveControlLocked(id, b)
	if err != nil {
		return out, false, err
	}
	old, found, err := s.liveAbortDispatchLocked(id, b)
	if err != nil || found {
		return old, false, err
	}
	request, found, err := s.liveCancelRequestLocked(id, b)
	if err != nil || !found || counts[LiveMigrationWorkerStartEvent] != 1 {
		return out, false, sgError(domain.CodeUnknownState, "original started migration/cancel missing")
	}
	now := time.Now().UTC()
	out = LiveMigrationAbortDispatch{Profile: append(json.RawMessage(nil), profile...), ProfileSHA256: hex.EncodeToString(sum[:]), OperationID: id, BindingSHA256: liveBindingHash(b), InputsSHA256: request.InputsSHA256, ReservedAt: now, Deadline: now.Add(30 * time.Second)}
	if err = s.appendLiveAuditLocked(id, LiveMigrationAbortDispatchEvent, out); err != nil {
		return out, false, err
	}
	if err = s.commitLiveMigrationLocked(); err != nil {
		return LiveMigrationAbortDispatch{}, false, err
	}
	return out, true, nil
}
func (s *Store) BeginLiveMigrationAbort(id string, b LiveMigrationBinding, want LiveMigrationAbortDispatch, workerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validLiveWorkerID(workerID) {
		return sgError(domain.CodeUsage, "invalid live abort worker")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	_, counts, err := s.checkLiveControlLocked(id, b)
	if err != nil {
		return err
	}
	d, found, err := s.liveAbortDispatchLocked(id, b)
	if err != nil || !found || !reflect.DeepEqual(d, want) || !time.Now().Before(d.Deadline) || counts[LiveMigrationAbortStartEvent] != 0 || counts[LiveMigrationAbortExitEvent] != 0 {
		return sgError(domain.CodeUnknownState, "live abort dispatch consumed or expired")
	}
	if err = s.appendLiveAuditLocked(id, LiveMigrationAbortStartEvent, liveMigrationAbortStart{workerID, d}); err != nil {
		return err
	}
	return s.commitLiveMigrationLocked()
}
func (s *Store) CheckLiveMigrationAbort(id string, b LiveMigrationBinding, workerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, counts, err := s.checkLiveControlLocked(id, b)
	if err != nil {
		return err
	}
	d, found, err := s.liveAbortDispatchLocked(id, b)
	if err != nil || !found || !time.Now().Before(d.Deadline) || counts[LiveMigrationAbortExitEvent] != 0 {
		return sgError(domain.CodeUnknownState, "live abort worker inactive or expired")
	}
	var w liveMigrationAbortStart
	found, err = s.liveAuditReadLocked(id, LiveMigrationAbortStartEvent, &w)
	if err != nil || !found || w.WorkerID != workerID || !reflect.DeepEqual(w.Dispatch, d) {
		return sgError(domain.CodeUnknownState, "live abort worker differs")
	}
	return nil
}
func (s *Store) RecordLiveMigrationAbortExit(id string, b LiveMigrationBinding, outcome string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if outcome != "rpc_returned" && outcome != "worker_failed_or_timed_out" {
		return sgError(domain.CodeUsage, "invalid live abort outcome")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	_, _, err := s.checkLiveControlLocked(id, b)
	if err != nil {
		return err
	}
	var old liveMigrationAbortExit
	found, err := s.liveAuditReadLocked(id, LiveMigrationAbortExitEvent, &old)
	if err != nil {
		return err
	}
	if found {
		if old.Outcome != outcome {
			return sgError(domain.CodeConflict, "live abort outcome differs")
		}
		return nil
	}
	if _, found, err := s.liveAbortDispatchLocked(id, b); err != nil || !found {
		return fmt.Errorf("original abort dispatch missing")
	}
	out := liveMigrationAbortExit{id, liveBindingHash(b), outcome, time.Now().UTC()}
	if err = s.appendLiveAuditLocked(id, LiveMigrationAbortExitEvent, out); err != nil {
		return err
	}
	return s.commitLiveMigrationLocked()
}

func (s *Store) LiveMigrationAbortDispatch(id string, b LiveMigrationBinding) (LiveMigrationAbortDispatch, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.liveAbortDispatchLocked(id, b)
}
func (s *Store) LiveMigrationAbortExitRecorded(id string, b LiveMigrationBinding) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, counts, err := s.checkLiveControlLocked(id, b)
	if err != nil {
		return false, err
	}
	return counts[LiveMigrationAbortExitEvent] == 1, nil
}
