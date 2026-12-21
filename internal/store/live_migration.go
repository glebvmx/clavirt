package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

var liveMigrationUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

const liveMigrationZeroUUID = "00000000-0000-0000-0000-000000000000"

const LiveMigrationHeld = "live_migration_held"
const LiveMigrationBindingEvent = "live_migration_binding"

// LiveMigrationBinding seals intent identity/profile, NOT native readiness. No native
// execution/resume/owner-commit API exists yet. The operation ID is its sole
// attempt identity; no cold intent, replay or classifier can grant a new worker.
type LiveMigrationBinding struct {
	Schema          int             `json:"schema"`
	VmID            string          `json:"vm_id"`
	Name            string          `json:"name"`
	LibvirtName     string          `json:"libvirt_name"`
	LibvirtUUID     string          `json:"libvirt_uuid"`
	ExpectedVersion int             `json:"expected_version"`
	SourceNode      string          `json:"source_node"`
	SourceHostUUID  string          `json:"source_host_uuid"`
	DestNode        string          `json:"dest_node"`
	DestHostUUID    string          `json:"dest_host_uuid"`
	Mode            string          `json:"mode"`
	Profile         json.RawMessage `json:"profile"`
	ProfileSHA256   string          `json:"profile_sha256"`
}

func (b LiveMigrationBinding) Validate() error {
	raw, err := json.Marshal(b.Profile)
	sum := sha256.Sum256(b.Profile)
	if b.Schema != 1 || b.VmID == "" || b.Name == "" || !liveMigrationUUID.MatchString(b.LibvirtUUID) || b.LibvirtUUID == liveMigrationZeroUUID || b.LibvirtName == "" || b.ExpectedVersion < 1 || b.SourceNode == "" || b.DestNode == "" || b.SourceNode == b.DestNode || !liveMigrationUUID.MatchString(b.SourceHostUUID) || b.SourceHostUUID == liveMigrationZeroUUID || !liveMigrationUUID.MatchString(b.DestHostUUID) || b.DestHostUUID == liveMigrationZeroUUID || b.SourceHostUUID == b.DestHostUUID || b.Mode != "precopy" || len(b.Profile) < 2 || len(b.Profile) > 2<<20 || b.Profile[0] != '{' || err != nil || string(raw) != string(b.Profile) || b.ProfileSHA256 != hex.EncodeToString(sum[:]) {
		return sgError(domain.CodeOwnership, "invalid immutable live migration binding")
	}
	return nil
}

func (s *Store) LiveMigrationBinding(opID string) (LiveMigrationBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.liveMigrationBindingLocked(opID)
}
func (s *Store) liveMigrationBindingLocked(opID string) (LiveMigrationBinding, error) {
	var b LiveMigrationBinding
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, LiveMigrationBindingEvent).Scan(&raw); err != nil {
		return b, err
	}
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return b, err
	}
	return b, b.Validate()
}

func (s *Store) hasLiveMigrationHistoryLocked() (bool, error) {
	for _, p := range []struct{ table, where string }{
		{"operations", "op_type='live_migrate'"},
		{"operation_audit", "event GLOB 'live_migration_*'"},
	} {
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, p.table).Scan(&n); err != nil {
			return false, err
		}
		if n == 0 {
			continue
		}
		if err := s.db.QueryRow("SELECT count(*) FROM " + p.table + " WHERE " + p.where).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) requireNoLiveMigrationFenceLocked(vmID string) error {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM vms v JOIN operations o ON o.operation_id=v.fencing_op_id WHERE v.vm_id=? AND o.op_type='live_migrate'`, vmID).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return sgError(domain.CodeConflict, "live migration fence requires original-intent reconciliation")
	}
	return nil
}

// HoldLiveMigration atomically commits marker4 + immutable binding + blocked
// intent + VM fence. It deliberately grants NO native execution. There is no
// transition to running or native completion here. Dedicated dispatch reservation
// retains BLOCKED/fence; only proven pre-dispatch cancellation can release it. The
// profile is an opaque sealed proposal, not a claim of compatibility/transport
// admission. A future executor must qualify it and add its own atomic gate.
func (s *Store) HoldLiveMigration(token, request string, b LiveMigrationBinding) (domain.Operation, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if token == "" || !json.Valid([]byte(request)) {
		return op, false, sgError(domain.CodeUsage, "invalid live migration intent")
	}
	if err := b.Validate(); err != nil {
		return op, false, err
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		if err = matchExistingOp(prior, domain.OpLiveMigrate, b.VmID, request); err != nil {
			return prior, true, err
		}
		actual, err := s.liveMigrationBindingLocked(prior.OperationID)
		if err != nil {
			return prior, true, err
		}
		a, _ := json.Marshal(actual)
		w, _ := json.Marshal(b)
		if string(a) != string(w) {
			return prior, true, sgError(domain.CodeOwnership, "replay differs from original live binding")
		}
		return prior, true, nil // No second worker, even if current VM/version changed.
	}
	// A read failure other than not-found must never authorize an insert.
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, false, err
	}
	if err = s.requireNoIPReservationLocked(b.VmID); err != nil {
		return op, false, err
	}
	vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, b.VmID))
	if err != nil {
		return op, false, err
	}
	var fence string
	if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, b.VmID).Scan(&fence); err != nil {
		return op, false, err
	}
	if vm.Version != b.ExpectedVersion || vm.NodeID != b.SourceNode || vm.LibvirtUUID != b.LibvirtUUID || vm.Name != b.Name || vm.LibvirtName != b.LibvirtName || vm.State != domain.VmActive || !vm.DataProtected || len(vm.ImportedInventory) == 0 || fence != "" {
		return op, false, sgError(domain.CodeOCC, "live migration VM identity/version/owner/state/fence changed")
	}
	var busy int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE vm_id=? AND status IN ('pending','running','blocked')`, b.VmID).Scan(&busy); err != nil {
		return op, false, err
	}
	if busy != 0 {
		return op, false, sgError(domain.CodeConflict, "VM has unfinished operation")
	}
	var marker string
	if err = s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&marker); err != nil {
		return op, false, err
	}
	version, err := parseSchemaVersion(marker)
	if err != nil || version < domain.SchemaVersion || version > domain.LiveMigrationSchemaVersion {
		return op, false, sgError(domain.CodeUnknownState, "unsupported live migration journal")
	}
	if _, err = s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version'`, fmt.Sprint(domain.LiveMigrationSchemaVersion)); err != nil {
		return op, false, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	expected := b.ExpectedVersion
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: domain.OpLiveMigrate, VmID: b.VmID, Status: domain.OpBlocked, Stage: LiveMigrationHeld, CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &expected, ClientToken: token, Payload: request, ErrorCode: string(domain.CodePolicyDeny), ErrorMessage: "live execution unqualified; immutable intent and fence retained"}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,error_code,error_message,created_at,updated_at,expected_vm_version,payload,client_token) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), op.VmID, string(op.Status), op.Stage, op.ErrorCode, op.ErrorMessage, now, now, expected, request, token); err != nil {
		return op, false, err
	}
	raw, _ := json.Marshal(b)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, op.OperationID, LiveMigrationBindingEvent, string(raw), now); err != nil {
		return op, false, err
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, op.OperationID, b.VmID); err != nil {
		return op, false, err
	}
	if s.FailNextCommit != nil {
		err = s.FailNextCommit
		s.FailNextCommit = nil
		return op, false, err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return op, false, err
	}
	return op, false, nil
}
