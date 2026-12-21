package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const BackupSourceClaimed = "backup_source_claimed"
const BackupBindingEvent = "backup_source_binding"

type BackupBinding struct {
	Schema   int             `json:"schema"`
	HostUUID string          `json:"host_uuid"`
	SourceVM domain.VmRecord `json:"source_vm"`
}

var backupUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (b BackupBinding) Validate() error {
	vm := b.SourceVM
	var inventory struct {
		Schema int    `json:"schema_version"`
		NodeID string `json:"node_id"`
		UUID   string `json:"libvirt_uuid"`
	}
	inventoryErr := json.Unmarshal(vm.ImportedInventory, &inventory)
	if inventoryErr != nil || (inventory.Schema != 1 && inventory.Schema != 2) || inventory.NodeID != vm.NodeID || inventory.UUID != vm.LibvirtUUID || b.Schema != 1 || !backupUUID.MatchString(b.HostUUID) || b.HostUUID == "00000000-0000-0000-0000-000000000000" || vm.VmID == "" || vm.Name == "" || vm.NodeID == "" || vm.Version < 1 || vm.State != domain.VmStopped || !vm.DataProtected || !backupUUID.MatchString(vm.LibvirtUUID) || vm.LibvirtUUID == "00000000-0000-0000-0000-000000000000" || vm.LibvirtName == "" || !json.Valid(vm.ImportedInventory) {
		return &policy.Error{Code: domain.CodeOwnership, Message: "backup requires a complete protected stopped imported VM binding"}
	}
	return nil
}
func (s *Store) BackupBinding(opID string) (BackupBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backupBindingLocked(opID)
}
func (s *Store) backupBindingLocked(opID string) (BackupBinding, error) {
	var b BackupBinding
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, BackupBindingEvent).Scan(&raw); err != nil {
		return b, err
	}
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return b, err
	}
	return b, b.Validate()
}
func (s *Store) backupVMAndFenceLocked(vmID string) (domain.VmRecord, string, error) {
	vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, vmID))
	if err == sql.ErrNoRows {
		return vm, "", &policy.Error{Code: domain.CodeNotFound, Message: "backup VM missing"}
	}
	if err != nil {
		return vm, "", err
	}
	var fence string
	err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, vmID).Scan(&fence)
	return vm, fence, err
}
func (s *Store) checkBackupVMLocked(b BackupBinding, fenceID string) error {
	if err := s.requireNoIPReservationLocked(b.SourceVM.VmID); err != nil {
		return err
	}
	vm, fence, err := s.backupVMAndFenceLocked(b.SourceVM.VmID)
	if err != nil {
		return err
	}
	if vm.Version != b.SourceVM.Version {
		return &policy.Error{Code: domain.CodeOCC, Message: "backup source version changed"}
	}
	actual, _ := json.Marshal(vm)
	expected, _ := json.Marshal(b.SourceVM)
	if string(actual) != string(expected) || fence != fenceID {
		return &policy.Error{Code: domain.CodeOwnership, Message: "backup source identity/resources/protection or VM fence changed"}
	}
	return nil
}
func (s *Store) backupCommitLocked() error {
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		return err
	}
	_, err := s.db.Exec(`COMMIT`)
	return err
}

// AdmitColdBackup records the immutable intent, complete source VM binding and
// VM fence atomically. It does not run host callbacks, create a backup or change
// VM version/state/owner/DATA. HostUUID is server configuration/probe input.
func (s *Store) AdmitColdBackup(token, vmID string, expectedVersion int, nodeID, hostUUID string) (domain.Operation, BackupBinding, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	var b BackupBinding
	if token == "" || vmID == "" || expectedVersion < 1 {
		return op, b, false, &policy.Error{Code: domain.CodeUsage, Message: "backup idempotency token, VM and positive expected version required"}
	}
	raw, _ := json.Marshal(struct {
		VMID    string `json:"vm_id"`
		Version int    `json:"expected_version"`
	}{vmID, expectedVersion})
	request := string(raw)
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, b, false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		if err = matchExistingOp(prior, domain.OpBackup, vmID, request); err != nil {
			return prior, b, true, err
		}
		b, err = s.backupBindingLocked(prior.OperationID)
		return prior, b, true, err // replay never authorizes another worker
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, b, false, err
	}
	if err := s.requireNoIPReservationLocked(vmID); err != nil {
		return op, b, false, err
	}
	vm, fence, err := s.backupVMAndFenceLocked(vmID)
	if err != nil {
		return op, b, false, err
	}
	if vm.Version != expectedVersion {
		return op, b, false, &policy.Error{Code: domain.CodeOCC, Message: "backup expected version differs"}
	}
	if vm.NodeID != nodeID {
		return op, b, false, &policy.Error{Code: domain.CodeOwnership, Message: "backup configured source node differs from owner"}
	}
	b = BackupBinding{Schema: 1, HostUUID: hostUUID, SourceVM: vm}
	if err = b.Validate(); err != nil {
		return op, b, false, err
	}
	var busy int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE vm_id=? AND status IN (?,?,?)`, vmID, string(domain.OpPending), string(domain.OpRunning), string(domain.OpBlocked)).Scan(&busy); err != nil {
		return op, b, false, err
	}
	if fence != "" || busy != 0 {
		return op, b, false, &policy.Error{Code: domain.CodeConflict, Message: "backup source already fenced or has incomplete work"}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: domain.OpBackup, VmID: vmID, Status: domain.OpRunning, Stage: BackupSourceClaimed, CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &expectedVersion, ClientToken: token, Payload: request}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token) VALUES(?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), vmID, string(op.Status), op.Stage, now, now, expectedVersion, request, token); err != nil {
		return op, b, false, err
	}
	binding, _ := json.Marshal(b)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, op.OperationID, BackupBindingEvent, string(binding), now); err != nil {
		return op, b, false, err
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, op.OperationID, vmID); err != nil {
		return op, b, false, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, b, false, err
	}
	committed = true
	return op, b, false, nil
}

// CheckBackupClaim is required by a future collector before effects. A sealed
// audit row alone is not permission: running state, same binding and live VM
// tuple/fence must all still match. Executor live lease is a separate condition.
func (s *Store) CheckBackupClaim(opID string, want BackupBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	return s.checkBackupClaimLocked(opID, want)
}
func (s *Store) checkBackupClaimLocked(opID string, want BackupBinding) error {
	return s.checkBackupClaimStatusLocked(opID, want, domain.OpRunning)
}
func (s *Store) checkBackupClaimStatusLocked(opID string, want BackupBinding, status domain.OpStatus) error {
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return err
	}
	actual, err := s.backupBindingLocked(opID)
	if err != nil {
		return err
	}
	a, _ := json.Marshal(actual)
	w, _ := json.Marshal(want)
	intent, _ := json.Marshal(struct {
		VMID    string `json:"vm_id"`
		Version int    `json:"expected_version"`
	}{actual.SourceVM.VmID, actual.SourceVM.Version})
	if op.OpType != domain.OpBackup || op.Stage != BackupSourceClaimed || op.Status != status || op.VmID != actual.SourceVM.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != actual.SourceVM.Version || string(a) != string(w) || op.Payload != string(intent) {
		return &policy.Error{Code: domain.CodeOwnership, Message: "backup operation or sealed source binding differs"}
	}
	return s.checkBackupVMLocked(actual, opID)
}

// Neither transition can release a fence or declare backup success. Orphan
// running work blocks conservatively; resume needs the exact original VM tuple.
func (s *Store) BlockColdBackup(opID string) (domain.Operation, error) {
	return s.transitionColdBackup(opID, nil)
}
func (s *Store) ResumeColdBackup(opID string, want BackupBinding) (domain.Operation, error) {
	return s.transitionColdBackup(opID, &want)
}
func (s *Store) transitionColdBackup(opID string, want *BackupBinding) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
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
	if op.OpType != domain.OpBackup || op.Stage != BackupSourceClaimed {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "not a cold backup source claim"}
	}
	if want == nil && op.Status == domain.OpBlocked {
		return op, nil
	}
	expected, next := domain.OpRunning, domain.OpBlocked
	event, code, message := "backup_orphan_blocked", string(domain.CodeUnknownState), "backup owner disappeared; source fence retained; no backup readiness implied"
	if want != nil {
		expected, next = domain.OpBlocked, domain.OpRunning
		event, code, message = "backup_claim_resumed", "", ""
		b, err := s.backupBindingLocked(opID)
		if err != nil {
			return op, err
		}
		if op.VmID != b.SourceVM.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != b.SourceVM.Version {
			return op, &policy.Error{Code: domain.CodeOwnership, Message: "backup intent differs from sealed source"}
		}
		a, _ := json.Marshal(b)
		w, _ := json.Marshal(want)
		if string(a) != string(w) {
			return op, &policy.Error{Code: domain.CodeOwnership, Message: "resume backup source binding differs"}
		}
		if err = s.checkBackupVMLocked(b, opID); err != nil {
			return op, err
		}
	}
	if op.Status != expected {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "backup claim not in resumable state"}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,error_code=?,error_message=?,updated_at=? WHERE operation_id=?`, string(next), nullStr(code), nullStr(message), now, opID); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, opID, event, `{}`, now); err != nil {
		return op, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, err
	}
	committed = true
	return s.getOperationLocked(opID)
}
