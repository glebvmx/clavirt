package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const LiveMigrationDispatched = "live_migration_dispatched"
const LiveMigrationDispatchEvent = "live_migration_dispatch"
const LiveMigrationCancelledHeld = "live_migration_cancelled_before_dispatch"
const LiveMigrationCancelledEvent = "live_migration_cancelled_held"

// Sealed native inputs are an opaque proposal, NOT readiness/authorization.
// A future executor must qualify the profile and hold the external writer lock
// before this reservation. No HTTP/native execution caller is installed yet.
type LiveMigrationDispatchSpec struct {
	NativeInputs json.RawMessage `json:"native_inputs"`
	InputsSHA256 string          `json:"inputs_sha256"`
	// Bounded candidate RPC/work budget, NOT a hypervisor completion deadline.
	// Expiry never authorizes a retry, cancellation completion or fence release.
	TimeoutSeconds int `json:"timeout_seconds"`
}

func (v LiveMigrationDispatchSpec) Validate() error {
	raw, err := json.Marshal(v.NativeInputs)
	sum := sha256.Sum256(v.NativeInputs)
	if len(v.NativeInputs) < 2 || len(v.NativeInputs) > 2<<20 || v.NativeInputs[0] != '{' || err != nil || string(raw) != string(v.NativeInputs) || v.InputsSHA256 != hex.EncodeToString(sum[:]) || v.TimeoutSeconds < 1 || v.TimeoutSeconds > 300 {
		return sgError(domain.CodeUsage, "invalid bounded live dispatch specification")
	}
	return nil
}

type LiveMigrationDispatch struct {
	OperationID   string                    `json:"operation_id"`
	BindingSHA256 string                    `json:"binding_sha256"`
	Spec          LiveMigrationDispatchSpec `json:"spec"`
	ReservedAt    time.Time                 `json:"reserved_at"`
	Deadline      time.Time                 `json:"deadline"`
}

func liveBindingHash(b LiveMigrationBinding) string {
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func (r LiveMigrationDispatch) validate(opID string, b LiveMigrationBinding) error {
	if err := r.Spec.Validate(); err != nil {
		return err
	}
	if r.OperationID != opID || r.BindingSHA256 != liveBindingHash(b) || r.ReservedAt.IsZero() || !r.Deadline.Equal(r.ReservedAt.Add(time.Duration(r.Spec.TimeoutSeconds)*time.Second)) {
		return sgError(domain.CodeOwnership, "live dispatch differs from original attempt")
	}
	return nil
}
func (s *Store) LiveMigrationDispatch(opID string) (LiveMigrationDispatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.liveMigrationBindingLocked(opID)
	if err != nil {
		return LiveMigrationDispatch{}, err
	}
	return s.liveMigrationDispatchLocked(opID, b)
}
func (s *Store) liveMigrationDispatchLocked(opID string, b LiveMigrationBinding) (LiveMigrationDispatch, error) {
	var raw string
	var r LiveMigrationDispatch
	// Require one receipt, not an arbitrary first row from ambiguous history.
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event=?`, opID, LiveMigrationDispatchEvent).Scan(&n); err != nil {
		return r, err
	}
	if n != 1 {
		return r, sgError(domain.CodeUnknownState, "live dispatch receipt missing or ambiguous")
	}
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, opID, LiveMigrationDispatchEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	return r, r.validate(opID, b)
}

// Must run inside the caller's transaction. Matches the ORIGINAL operation
// and sealed binding only; this does not check current VM authority or grant
// execution. First dispatch/cancellation checks VM and fence separately.
func (s *Store) checkLiveMigrationBindingLocked(opID string, want LiveMigrationBinding) (domain.Operation, error) {
	var op domain.Operation
	if err := want.Validate(); err != nil {
		return op, err
	}
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return op, err
	}
	if op.OpType != domain.OpLiveMigrate || op.VmID != want.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != want.ExpectedVersion {
		return op, sgError(domain.CodeOwnership, "live intent identity/version differs")
	}
	actual, err := s.liveMigrationBindingLocked(opID)
	if err != nil {
		return op, err
	}
	a, _ := json.Marshal(actual)
	w, _ := json.Marshal(want)
	if string(a) != string(w) {
		return op, sgError(domain.CodeOwnership, "live binding changed")
	}
	return op, nil
}
func (s *Store) checkLiveMigrationVMFenceLocked(opID string, b LiveMigrationBinding) error {
	var marker string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&marker); err != nil {
		return err
	}
	if marker != fmt.Sprint(domain.LiveMigrationSchemaVersion) {
		return sgError(domain.CodeUnknownState, "live schema fence changed")
	}
	vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, b.VmID))
	if err != nil {
		return err
	}
	var fence string
	if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, b.VmID).Scan(&fence); err != nil {
		return err
	}
	if vm.Version != b.ExpectedVersion || vm.NodeID != b.SourceNode || vm.LibvirtUUID != b.LibvirtUUID || vm.LibvirtName != b.LibvirtName || vm.Name != b.Name || vm.State != domain.VmActive || !vm.DataProtected || len(vm.ImportedInventory) == 0 || fence != opID {
		return sgError(domain.CodeOCC, "live VM authority or original fence changed")
	}
	return nil
}
func (s *Store) requireOnlyLiveBindingLocked(opID string) error {
	var count, binding int
	if err := s.db.QueryRow(`SELECT count(*),COALESCE(sum(CASE WHEN event=? THEN 1 ELSE 0 END),0) FROM operation_audit WHERE operation_id=?`, LiveMigrationBindingEvent, opID).Scan(&count, &binding); err != nil {
		return err
	}
	if count != 1 || binding != 1 {
		return sgError(domain.CodeUnknownState, "held intent contains execution or unknown history; retain fence")
	}
	return nil
}
func (s *Store) commitLiveMigrationLocked() error {
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		return err
	}
	_, err := s.db.Exec(`COMMIT`)
	return err
}

// ReserveLiveMigrationDispatch returns fresh=true ONLY for the commit that
// durably records the original attempt. Replays, including an expired deadline,
// return fresh=false: never dispatch again. A process lost between COMMIT and
// native call is uncertain; reconcile this receipt, do not replace/retry it.
// fresh is a journal property, NOT transport/profile qualification or a grant.
// This increment has no native caller. Status stays BLOCKED and fence retained
// even when the eventual native call reports success or a client times out.
func (s *Store) ReserveLiveMigrationDispatch(opID string, b LiveMigrationBinding, spec LiveMigrationDispatchSpec) (LiveMigrationDispatch, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var receipt LiveMigrationDispatch
	if err := spec.Validate(); err != nil {
		return receipt, false, err
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return receipt, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.checkLiveMigrationBindingLocked(opID, b)
	if err != nil {
		return receipt, false, err
	}
	if op.Status == domain.OpBlocked && op.Stage == LiveMigrationDispatched {
		receipt, err = s.liveMigrationDispatchLocked(opID, b)
		if err != nil {
			return receipt, false, err
		}
		a, _ := json.Marshal(receipt.Spec)
		w, _ := json.Marshal(spec)
		if string(a) != string(w) {
			return receipt, false, sgError(domain.CodeConflict, "dispatch replay differs from sealed inputs/budget")
		}
		return receipt, false, nil
	}
	if op.Status != domain.OpBlocked || op.Stage != LiveMigrationHeld {
		return receipt, false, sgError(domain.CodeConflict, "live attempt is not held for first dispatch")
	}
	if err = s.checkLiveMigrationVMFenceLocked(opID, b); err != nil {
		return receipt, false, err
	}
	if err = s.requireOnlyLiveBindingLocked(opID); err != nil {
		return receipt, false, err
	}
	now := time.Now().UTC()
	receipt = LiveMigrationDispatch{OperationID: opID, BindingSHA256: liveBindingHash(b), Spec: spec, ReservedAt: now, Deadline: now.Add(time.Duration(spec.TimeoutSeconds) * time.Second)}
	raw, _ := json.Marshal(receipt)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, LiveMigrationDispatchEvent, string(raw), float64(now.UnixNano())/1e9); err != nil {
		return receipt, false, err
	}
	res, err := s.db.Exec(`UPDATE operations SET stage=?,updated_at=?,error_code=?,error_message=? WHERE operation_id=? AND status='blocked' AND stage=?`, LiveMigrationDispatched, float64(now.UnixNano())/1e9, string(domain.CodeUnknownState), "dispatch reserved; reconcile original native attempt, no automatic retry", opID, LiveMigrationHeld)
	if err != nil {
		return receipt, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return receipt, false, sgError(domain.CodeConflict, "live dispatch CAS lost")
	}
	if err = s.commitLiveMigrationLocked(); err != nil {
		return receipt, false, err
	}
	return receipt, true, nil
}

// CancelHeldLiveMigration resolves ONLY a proven no-dispatch held intent. No
// AbortJob, native cancellation or post-dispatch observation can use this path.
// Exactly the original binding-only audit must exist. Any dispatch/unknown event
// refuses before changing owner/version/fence. The version bump invalidates
// stale clients; source identity, DATA and retained resources remain intact.
func (s *Store) CancelHeldLiveMigration(opID string, b LiveMigrationBinding) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.checkLiveMigrationBindingLocked(opID, b)
	if err != nil {
		return op, err
	}
	if op.Status == domain.OpResolved && op.Stage == LiveMigrationCancelledHeld {
		var total, receipts int
		if err = s.db.QueryRow(`SELECT count(*),COALESCE(sum(CASE WHEN event=? THEN 1 ELSE 0 END),0) FROM operation_audit WHERE operation_id=?`, LiveMigrationCancelledEvent, opID).Scan(&total, &receipts); err != nil {
			return op, err
		}
		if total != 2 || receipts != 1 {
			return op, sgError(domain.CodeUnknownState, "cancelled held intent has ambiguous history")
		}
		var raw string
		if err = s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, opID, LiveMigrationCancelledEvent).Scan(&raw); err != nil {
			return op, err
		}
		want := fmt.Sprintf(`{"binding_sha256":%q,"version_after":%d}`, liveBindingHash(b), b.ExpectedVersion+1)
		if raw != want {
			return op, sgError(domain.CodeOwnership, "held cancellation receipt differs")
		}
		return op, nil // Original receipt, no writes even after a later VM operation.
	}
	if op.Status != domain.OpBlocked || op.Stage != LiveMigrationHeld {
		return op, sgError(domain.CodeConflict, "native/unknown dispatch cannot use no-effect held cancellation")
	}
	if err = s.checkLiveMigrationVMFenceLocked(opID, b); err != nil {
		return op, err
	}
	if err = s.requireOnlyLiveBindingLocked(opID); err != nil {
		return op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	raw := fmt.Sprintf(`{"binding_sha256":%q,"version_after":%d}`, liveBindingHash(b), b.ExpectedVersion+1)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, LiveMigrationCancelledEvent, raw, now); err != nil {
		return op, err
	}
	res, err := s.db.Exec(`UPDATE vms SET fencing_op_id=NULL,version=version+1 WHERE vm_id=? AND version=? AND fencing_op_id=?`, b.VmID, b.ExpectedVersion, opID)
	if err != nil {
		return op, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return op, sgError(domain.CodeConflict, "held cancellation VM CAS lost")
	}
	res, err = s.db.Exec(`UPDATE operations SET status='resolved',stage=?,updated_at=? WHERE operation_id=? AND status='blocked' AND stage=?`, LiveMigrationCancelledHeld, now, opID, LiveMigrationHeld)
	if err != nil {
		return op, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return op, sgError(domain.CodeConflict, "held cancellation operation CAS lost")
	}
	if err = s.commitLiveMigrationLocked(); err != nil {
		return op, err
	}
	op.Status = domain.OpResolved
	op.Stage = LiveMigrationCancelledHeld
	op.UpdatedAt = now
	return op, nil
}
