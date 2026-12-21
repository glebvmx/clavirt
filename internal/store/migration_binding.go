package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const MigrationPrepared = "migration_prepared"
const MigrationBindingEvent = "migration_binding"

// Immutable server-derived identity/plan. Request payload remains separate so
// replay is independent of later progress, VM versions and endpoint availability.
type MigrationBinding struct {
	Schema          int             `json:"schema"`
	VmID            string          `json:"vm_id"`
	Name            string          `json:"name"`
	LibvirtUUID     string          `json:"libvirt_uuid"`
	ExpectedVersion int             `json:"expected_version"`
	SourceNode      string          `json:"source_node"`
	SourceHostUUID  string          `json:"source_host_uuid"`
	DestNode        string          `json:"dest_node"`
	DestHostUUID    string          `json:"dest_host_uuid"`
	DestRoot        string          `json:"dest_root"`
	DestPool        string          `json:"dest_pool"`
	PlanSHA256      string          `json:"plan_sha256"`
	Plan            json.RawMessage `json:"plan"`
}

func (b MigrationBinding) Validate() error {
	canonical, err := json.Marshal(b.Plan)
	h := sha256.Sum256(b.Plan)
	if b.Schema != 1 || b.VmID == "" || b.Name == "" || b.LibvirtUUID == "" || b.ExpectedVersion < 1 || b.SourceNode == "" || b.DestNode == "" || b.SourceNode == b.DestNode || b.SourceHostUUID == "" || b.DestHostUUID == "" || b.SourceHostUUID == b.DestHostUUID || b.DestRoot == "" || b.DestPool == "" || len(b.Plan) < 2 || len(b.Plan) > 2<<20 || b.Plan[0] != '{' || err != nil || string(canonical) != string(b.Plan) || b.PlanSHA256 != hex.EncodeToString(h[:]) {
		return &policy.Error{Code: domain.CodeOwnership, Message: "invalid immutable migration binding"}
	}
	return nil
}

func (s *Store) MigrationBinding(opID string) (MigrationBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.migrationBindingLocked(opID)
}

func (s *Store) migrationBindingLocked(opID string) (MigrationBinding, error) {
	var b MigrationBinding
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, MigrationBindingEvent).Scan(&raw); err != nil {
		return b, err
	}
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return b, err
	}
	return b, b.Validate()
}

func (s *Store) migrationVMLocked(b MigrationBinding, fenceID string) error {
	if err := s.requireNoIPReservationLocked(b.VmID); err != nil {
		return err
	}
	vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, b.VmID))
	if err != nil {
		return err
	}
	var fence string
	if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, b.VmID).Scan(&fence); err != nil {
		return err
	}
	if vm.Version != b.ExpectedVersion || vm.NodeID != b.SourceNode || vm.LibvirtUUID != b.LibvirtUUID || vm.Name != b.Name || vm.State != domain.VmStopped || len(vm.ImportedInventory) == 0 || fence != fenceID {
		return &policy.Error{Code: domain.CodeOCC, Message: "migration VM ownership, version, identity or fence changed"}
	}
	return nil
}

// CheckMigrationPreparation is the read-only guard for a future transport
// consumer. It checks the SAME sealed binding, live status and source fence;
// reading an audit row alone is not permission for destination effects.
func (s *Store) CheckMigrationPreparation(opID string, want MigrationBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := want.Validate(); err != nil {
		return err
	}
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	return s.checkMigrationPreparationLocked(opID, want)
}

func (s *Store) checkMigrationPreparationLocked(opID string, want MigrationBinding) error {
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return err
	}
	if op.OpType != domain.OpColdMigrate || op.Status != domain.OpRunning || op.Stage != MigrationPrepared || op.VmID != want.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != want.ExpectedVersion {
		return &policy.Error{Code: domain.CodeConflict, Message: "migration is not prepared for transport"}
	}
	actual, err := s.migrationBindingLocked(opID)
	if err != nil {
		return err
	}
	a, err := json.Marshal(actual)
	if err != nil {
		return err
	}
	w, err := json.Marshal(want)
	if err != nil {
		return err
	}
	if string(a) != string(w) {
		return &policy.Error{Code: domain.CodeOwnership, Message: "transport binding differs from sealed migration"}
	}
	return s.migrationVMLocked(actual, opID)
}

// AdmitMigration inserts journal + immutable binding + VM fence in one commit.
// No host callbacks execute inside this transaction. Same-token races return the
// original row and never authorize a second worker.
func (s *Store) AdmitMigration(token, request string, b MigrationBinding) (domain.Operation, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if token == "" || !json.Valid([]byte(request)) {
		return op, false, &policy.Error{Code: domain.CodeUsage, Message: "invalid migration intent"}
	}
	if err := b.Validate(); err != nil {
		return op, false, err
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		if err = matchExistingOp(prior, domain.OpColdMigrate, b.VmID, request); err != nil {
			return prior, true, err
		}
		return prior, true, nil // read-only replay; deferred rollback releases transaction
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, false, err
	}
	if err = s.migrationVMLocked(b, ""); err != nil {
		return op, false, err
	}
	var busy int
	err = s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE (vm_id=? AND status=?) OR (op_type IN (?,?) AND status IN (?,?,?))`, b.VmID, string(domain.OpBlocked), string(domain.OpColdMigrate), string(domain.OpColdMigrateRollback), string(domain.OpPending), string(domain.OpRunning), string(domain.OpBlocked)).Scan(&busy)
	if err != nil {
		return op, false, err
	}
	if busy != 0 {
		return op, false, &policy.Error{Code: domain.CodeConflict, Message: "migration or blocked VM operation already owns admission"}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	expected := b.ExpectedVersion
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: domain.OpColdMigrate, VmID: b.VmID, Status: domain.OpRunning, Stage: MigrationPrepared, CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &expected, ClientToken: token, Payload: request}
	_, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token) VALUES (?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), op.VmID, string(op.Status), op.Stage, now, now, expected, request, token)
	if err != nil {
		return op, false, err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return op, false, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, op.OperationID, MigrationBindingEvent, string(raw), now); err != nil {
		return op, false, err
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, op.OperationID, b.VmID); err != nil {
		return op, false, err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return op, false, err
	}
	committed = true
	return op, false, nil
}

// Preparation transitions cannot release a fence or declare migration success.
func (s *Store) BlockMigrationPreparation(opID string) (domain.Operation, error) {
	return s.transitionMigrationPreparation(opID, nil, nil)
}

func (s *Store) ResumeMigrationPreparation(opID string, expected MigrationBinding) (domain.Operation, error) {
	return s.transitionMigrationPreparation(opID, &expected, nil)
}

func (s *Store) transitionMigrationPreparation(opID string, expected *MigrationBinding, beforeResume func(MigrationBinding) error) (domain.Operation, error) {
	resume := expected != nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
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
	if !resume && op.OpType == domain.OpColdMigrate && op.Stage == MigrationPrepared && op.Status == domain.OpBlocked {
		return op, nil
	}
	want, next := domain.OpRunning, domain.OpBlocked
	if resume {
		want, next = domain.OpBlocked, domain.OpRunning
	}
	if op.OpType != domain.OpColdMigrate || op.Stage != MigrationPrepared || op.Status != want {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "migration preparation status changed"}
	}
	b, err := s.migrationBindingLocked(opID)
	if err != nil {
		return op, err
	}
	if expected != nil {
		if err := expected.Validate(); err != nil {
			return op, err
		}
		actual, _ := json.Marshal(b)
		want, _ := json.Marshal(expected)
		if string(actual) != string(want) {
			return op, &policy.Error{Code: domain.CodeOwnership, Message: "resume binding differs from sealed migration"}
		}
	}
	if op.VmID != b.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != b.ExpectedVersion {
		return op, &policy.Error{Code: domain.CodeOwnership, Message: "migration operation binding changed"}
	}
	if err = s.migrationVMLocked(b, opID); err != nil {
		return op, err
	}
	if beforeResume != nil {
		if err = beforeResume(b); err != nil {
			return op, err
		}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	code, message := "", ""
	if !resume {
		code, message = string(domain.CodeUnknownState), "prepared migration requires recovery; immutable binding and source fence retained"
	}
	res, err := s.db.Exec(`UPDATE operations SET status=?,updated_at=?,error_code=?,error_message=? WHERE operation_id=? AND status=? AND stage=?`, string(next), now, nullStr(code), nullStr(message), opID, string(want), MigrationPrepared)
	if err != nil {
		return op, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "migration preparation CAS lost"}
	}
	event := "migration_preparation_blocked"
	if resume {
		event = "migration_preparation_resumed"
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, event, `{"fence_retained":true}`, now); err != nil {
		return op, err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		return op, err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return op, err
	}
	committed = true
	op.Status, op.UpdatedAt, op.ErrorCode, op.ErrorMessage = next, now, code, message
	return op, nil
}
