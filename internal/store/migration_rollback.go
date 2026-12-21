package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const MigrationRollbackPrepared = "migration_rollback_prepared"
const MigrationRollbackEvent = "migration_rollback_committed"

type MigrationRollbackRequest struct {
	Schema               int    `json:"schema"`
	VmID                 string `json:"vm_id"`
	MigrationOperationID string `json:"migration_operation_id"`
	ExpectedVersion      int    `json:"expected_version"`
}

type MigrationRollbackProof struct {
	SourceInventory                                     json.RawMessage
	Namespace                                           string
	Definition                                          MigrationDefinitionReceipt
	SourceVerified, DestinationOff, DestinationVerified bool
}

type MigrationRollbackReceipt struct {
	Schema               int             `json:"schema"`
	MigrationOperationID string          `json:"migration_operation_id"`
	SourceVM             domain.VmRecord `json:"source_vm"` // destination owner before rollback
	DestVM               domain.VmRecord `json:"dest_vm"`   // retained source becomes owner
}

func (s *Store) rollbackContextLocked(op domain.Operation, migrationID string) (MigrationBinding, MigrationOwnershipReceipt, error) {
	var b MigrationBinding
	var owner MigrationOwnershipReceipt
	var request MigrationRollbackRequest
	if json.Unmarshal([]byte(op.Payload), &request) != nil || request.Schema != 1 || request.MigrationOperationID != migrationID || request.VmID != op.VmID || op.OpType != domain.OpColdMigrateRollback || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != request.ExpectedVersion {
		return b, owner, stagingError("rollback intent binding changed")
	}
	original, err := s.getOperationLocked(migrationID)
	if err != nil {
		return b, owner, err
	}
	b, err = s.migrationBindingLocked(migrationID)
	if err != nil {
		return b, owner, err
	}
	owner, found, err := s.migrationOwnershipLocked(migrationID)
	if err != nil {
		return b, owner, err
	}
	if !found || original.OpType != domain.OpColdMigrate || original.Status != domain.OpSucceeded || original.VmID != op.VmID || b.VmID != op.VmID || owner.PlanSHA256 != b.PlanSHA256 || owner.DestVM.Version != request.ExpectedVersion || owner.SourceVM.NodeID != b.SourceNode || owner.DestVM.NodeID != b.DestNode || owner.SourceVM.LibvirtUUID != b.LibvirtUUID || owner.DestVM.LibvirtUUID != b.LibvirtUUID {
		return b, owner, stagingError("rollback requires exact committed forward owner")
	}
	return b, owner, nil
}

func (s *Store) checkRollbackOwnerLocked(op domain.Operation, owner MigrationOwnershipReceipt) error {
	if err := s.requireNoIPReservationLocked(op.VmID); err != nil {
		return err
	}
	if (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) || op.Stage != MigrationRollbackPrepared {
		return stagingError("rollback is not prepared")
	}
	vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, op.VmID))
	if err != nil {
		return err
	}
	var fence string
	if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, op.VmID).Scan(&fence); err != nil {
		return err
	}
	if fence != op.OperationID || !reflect.DeepEqual(vm, owner.DestVM) || vm.State != domain.VmStopped {
		return &policy.Error{Code: domain.CodeOCC, Message: "rollback owner changed or destination has progressed; reverse transfer/restore required"}
	}
	return nil
}

func (s *Store) CheckMigrationRollback(opID, migrationID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return err
	}
	_, owner, err := s.rollbackContextLocked(op, migrationID)
	if err != nil {
		return err
	}
	return s.checkRollbackOwnerLocked(op, owner)
}

// Admission fences the current B owner atomically, before reading either host.
// It refuses even a single confirmed B power/version transition since commit.
func (s *Store) AdmitMigrationRollback(token string, request MigrationRollbackRequest) (domain.Operation, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if token == "" || request.Schema != 1 || request.VmID == "" || request.MigrationOperationID == "" || request.ExpectedVersion < 2 {
		return op, false, &policy.Error{Code: domain.CodeUsage, Message: "invalid retained-source rollback request"}
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return op, false, err
	}
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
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
		return prior, true, matchExistingOp(prior, domain.OpColdMigrateRollback, request.VmID, string(raw))
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, false, err
	}
	if err := s.requireNoIPReservationLocked(request.VmID); err != nil {
		return op, false, err
	}
	expected := request.ExpectedVersion
	now := float64(time.Now().UnixNano()) / 1e9
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: domain.OpColdMigrateRollback, VmID: request.VmID, Status: domain.OpRunning, Stage: MigrationRollbackPrepared, CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &expected, ClientToken: token, Payload: string(raw)}
	_, owner, err := s.rollbackContextLocked(op, request.MigrationOperationID)
	if err != nil {
		return op, false, err
	}
	var busy int
	err = s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE (vm_id=? AND status=?) OR (op_type IN (?,?) AND status IN (?,?,?))`, request.VmID, string(domain.OpBlocked), string(domain.OpColdMigrate), string(domain.OpColdMigrateRollback), string(domain.OpPending), string(domain.OpRunning), string(domain.OpBlocked)).Scan(&busy)
	if err != nil {
		return op, false, err
	}
	if busy != 0 {
		return op, false, stagingError("another operation owns rollback admission")
	}
	res, err := s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=? AND version=? AND COALESCE(fencing_op_id,'')=''`, op.OperationID, op.VmID, expected)
	if err != nil {
		return op, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return op, false, stagingError("rollback owner fence or version changed")
	}
	if err = s.checkRollbackOwnerLocked(op, owner); err != nil {
		return op, false, err
	}
	_, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token) VALUES (?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), op.VmID, string(op.Status), op.Stage, now, now, expected, op.Payload, token)
	if err != nil {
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
	committed = true
	return op, false, nil
}

func (s *Store) BlockMigrationRollback(opID string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return op, err
	}
	if op.OpType != domain.OpColdMigrateRollback || op.Stage != MigrationRollbackPrepared || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, stagingError("rollback is not recoverable")
	}
	if op.Status == domain.OpBlocked {
		return op, nil
	}
	now := float64(time.Now().UnixNano()) / 1e9
	_, err = s.db.Exec(`UPDATE operations SET status=?,updated_at=?,error_code=?,error_message=? WHERE operation_id=? AND status=?`, string(domain.OpBlocked), now, string(domain.CodeUnknownState), "retained-source rollback requires fresh off/bytes proof; destination fence retained", opID, string(domain.OpRunning))
	if err != nil {
		return op, err
	}
	return s.getOperationLocked(opID)
}

func (s *Store) MigrationRollback(opID string) (MigrationRollbackReceipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.migrationRollbackLocked(opID)
}
func (s *Store) migrationRollbackLocked(opID string) (MigrationRollbackReceipt, bool, error) {
	var r MigrationRollbackReceipt
	var raw string
	err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, MigrationRollbackEvent).Scan(&raw)
	if err == sql.ErrNoRows {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	err = json.Unmarshal([]byte(raw), &r)
	if err == nil && (r.Schema != 1 || r.SourceVM.VmID != r.DestVM.VmID || r.DestVM.Version != r.SourceVM.Version+1 || r.SourceVM.NodeID == r.DestVM.NodeID) {
		err = stagingError("invalid rollback receipt")
	}
	return r, err == nil, err
}

// Reverse owner is journal-only, never Start/Delete. Both resource sets remain
// reserved. The monotonic version makes every pre-rollback power intent stale.
func (s *Store) CommitMigrationRollback(opID, migrationID string, proof MigrationRollbackProof) (MigrationRollbackReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result MigrationRollbackReceipt
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return result, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return result, err
	}
	b, owner, err := s.rollbackContextLocked(op, migrationID)
	if err != nil {
		return result, err
	}
	if !proof.SourceVerified || !proof.DestinationOff || !proof.DestinationVerified || proof.Namespace != owner.Namespace || proof.Definition != owner.Definition {
		return result, stagingError("rollback off/bytes proof incomplete or changed")
	}
	prior, found, err := s.migrationRollbackLocked(opID)
	if err != nil {
		return result, err
	}
	if found {
		if op.Status != domain.OpSucceeded || prior.MigrationOperationID != migrationID {
			return result, stagingError("rollback receipt/intent changed")
		}
		return prior, nil
	}
	if err = s.checkRollbackOwnerLocked(op, owner); err != nil {
		return result, err
	}
	raw, err := json.Marshal(owner.SourceVM)
	if err != nil {
		return result, err
	}
	var next domain.VmRecord
	if err = json.Unmarshal(raw, &next); err != nil {
		return result, err
	}
	next.Version = owner.DestVM.Version + 1
	// The source import snapshot can predate guest writes. Persist fresh source
	// metadata supplied by the guarded discovery/byte proof, never old file stats.
	var observed struct {
		Schema int    `json:"schema_version"`
		Node   string `json:"node_id"`
		UUID   string `json:"libvirt_uuid"`
		Files  []struct {
			Path string `json:"path"`
		} `json:"files"`
	}
	if err = json.Unmarshal(proof.SourceInventory, &observed); err != nil {
		return result, stagingError("rollback fresh source inventory missing")
	}
	if observed.Schema != 1 || observed.Node != b.SourceNode || observed.UUID != b.LibvirtUUID || len(observed.Files) != len(next.Volumes) {
		return result, stagingError("rollback source inventory identity/resource set changed")
	}
	files := map[string]bool{}
	for _, f := range observed.Files {
		if files[f.Path] {
			return result, stagingError("duplicate rollback source resource")
		}
		files[f.Path] = true
	}
	for _, v := range next.Volumes {
		if !files[v.Path] {
			return result, stagingError("rollback source inventory omits retained resource")
		}
	}
	var inventory map[string]json.RawMessage
	if err = json.Unmarshal(proof.SourceInventory, &inventory); err != nil || inventory == nil {
		return result, stagingError("retained source inventory invalid")
	}
	for key, value := range map[string]any{"schema_version": 2, "metadata_origin": "migration_rollback_verified_source", "fingerprint": "", "commit_ready": false, "existing_vm_id": next.VmID, "existing_version": next.Version} {
		inventory[key], err = json.Marshal(value)
		if err != nil {
			return result, err
		}
	}
	next.ImportedInventory, err = json.Marshal(inventory)
	if err != nil {
		return result, err
	}
	next.RetainedImportInventories = append(append([]json.RawMessage(nil), owner.DestVM.RetainedImportInventories...), append(json.RawMessage(nil), owner.DestVM.ImportedInventory...))
	if err = s.putVMTx(next); err != nil {
		return result, err
	}
	res, err := s.db.Exec(`UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND version=? AND fencing_op_id=?`, op.VmID, next.Version, opID)
	if err != nil {
		return result, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return result, stagingError("rollback fence changed")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	_, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=?,error_code=NULL,error_message=NULL WHERE operation_id=?`, string(domain.OpSucceeded), MigrationRollbackEvent, now, opID)
	if err != nil {
		return result, err
	}
	result = MigrationRollbackReceipt{Schema: 1, MigrationOperationID: migrationID, SourceVM: owner.DestVM, DestVM: next}
	raw, err = json.Marshal(result)
	if err != nil {
		return result, err
	}
	_, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, MigrationRollbackEvent, string(raw), now)
	if err != nil {
		return result, err
	}
	if s.FailNextCommit != nil {
		err = s.FailNextCommit
		s.FailNextCommit = nil
		return result, err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return result, err
	}
	committed = true
	return result, nil
}
