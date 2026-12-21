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

const OpPrepareCopy domain.OpType = "prepare_copy"
const CopyPreparing = "copy_preparing"

// CopyBinding reserves a new identity before any file or libvirt effect. It is
// deliberately not an import of the original UUID or a backup recovery claim.
type CopyBinding struct {
	ProfileSHA256 string          `json:"profile_sha256"`
	HostUUID      string          `json:"host_uuid"`
	VM            domain.VmRecord `json:"vm"`
}

func copyConflict(msg string) error { return &policy.Error{Code: domain.CodeConflict, Message: msg} }

func (s *Store) AdmitCopy(b CopyBinding, token string) (op domain.Operation, reused bool, err error) {
	if token == "" || len(token) > 256 || len(b.ProfileSHA256) != 64 || b.HostUUID == "" || b.VM.VmID == "" || b.VM.VmID != b.VM.LibvirtUUID || b.VM.Name == "" || b.VM.NodeID == "" || b.VM.Version != 1 || b.VM.State != domain.VmStopped || !b.VM.DataProtected || len(b.VM.ImportedInventory) != 0 || len(b.VM.Volumes) != 2 {
		return op, false, copyConflict("invalid copy reservation")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return op, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	prior, lookup := s.getOperationByClientTokenLocked(token)
	if lookup == nil {
		if prior.OpType != OpPrepareCopy || prior.Payload != string(raw) {
			return prior, true, copyConflict("copy token payload mismatch")
		}
		return prior, true, nil
	}
	if pe, ok := lookup.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, false, lookup
	}
	vms, err := s.importVMsLocked()
	if err != nil {
		return op, false, err
	}
	for _, v := range vms {
		if v.VmID == b.VM.VmID || v.LibvirtUUID == b.VM.LibvirtUUID || v.Name == b.VM.Name || v.Mac == b.VM.Mac {
			return op, false, copyConflict("copy identity already reserved")
		}
		for _, a := range v.Volumes {
			for _, f := range b.VM.Volumes {
				if a.Path == f.Path {
					return op, false, copyConflict("copy file already reserved")
				}
			}
		}
	}
	var busy int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE status IN ('pending','running','blocked') AND op_type IN ('create','enroll','import','prepare_copy')`).Scan(&busy); err != nil {
		return op, false, err
	}
	if busy != 0 {
		return op, false, copyConflict("namespace operation in flight")
	}
	if err = s.putVMTx(b.VM); err != nil {
		return op, false, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	version := 0
	op = domain.Operation{OperationID: fmt.Sprintf("op-copy-%d", time.Now().UnixNano()), OpType: OpPrepareCopy, VmID: b.VM.VmID, Status: domain.OpRunning, Stage: CopyPreparing, CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &version, ClientToken: token, Payload: string(raw)}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token) VALUES (?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), op.VmID, string(op.Status), op.Stage, now, now, 0, op.Payload, token); err != nil {
		return op, false, err
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, op.OperationID, op.VmID); err != nil {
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

func (s *Store) checkCopyLocked(opID string, b CopyBinding, status domain.OpStatus) (domain.Operation, error) {
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return op, err
	}
	raw, _ := json.Marshal(b)
	vm, fence, err := s.backupVMAndFenceLocked(b.VM.VmID)
	if err != nil {
		return op, err
	}
	if op.OpType != OpPrepareCopy || op.Stage != CopyPreparing || op.Status != status || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != 0 || op.Payload != string(raw) || op.VmID != vm.VmID || fence != opID || !reflect.DeepEqual(vm, b.VM) {
		return op, copyConflict("copy claim changed")
	}
	return op, nil
}
func (s *Store) CheckCopy(opID string, b CopyBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.checkCopyLocked(opID, b, domain.OpRunning)
	return err
}

// Idempotent under stale reconcile snapshots; never demote a completed result.
func (s *Store) BlockCopy(opID string) (op domain.Operation, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	if op, err = s.getOperationLocked(opID); err != nil {
		return
	}
	if op.OpType != OpPrepareCopy {
		return op, copyConflict("not a copy operation")
	}
	if op.Status == domain.OpSucceeded || op.Status == domain.OpBlocked {
		return op, nil
	}
	var b CopyBinding
	if err = json.Unmarshal([]byte(op.Payload), &b); err != nil {
		return
	}
	if _, err = s.checkCopyLocked(opID, b, domain.OpRunning); err != nil {
		return
	}
	op.Status = domain.OpBlocked
	op.ErrorCode = string(domain.CodeUnknownState)
	op.ErrorMessage = "copy outcome requires explicit verification; no effect retry"
	op.UpdatedAt = float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,error_code=?,error_message=?,updated_at=? WHERE operation_id=?`, string(op.Status), op.ErrorCode, op.ErrorMessage, op.UpdatedAt, opID); err != nil {
		return
	}
	_, err = s.db.Exec(`COMMIT`)
	return
}

// Resume reacquires the exact original blocked claim; it does not select effects.
// Default resume is verification-only. Explicit definition recovery must verify
// retained files/isolation and reconcile presence; it never grants another copy.
func (s *Store) ResumeCopy(opID string, b CopyBinding) (op domain.Operation, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	if op, err = s.checkCopyLocked(opID, b, domain.OpBlocked); err != nil {
		return
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,updated_at=? WHERE operation_id=?`, string(domain.OpRunning), float64(time.Now().UnixNano())/1e9, opID); err != nil {
		return
	}
	_, err = s.db.Exec(`COMMIT`)
	op.Status = domain.OpRunning
	return
}

func (s *Store) CompleteCopy(opID string, b CopyBinding, inventory json.RawMessage) (vm domain.VmRecord, op domain.Operation, err error) {
	if len(inventory) == 0 {
		return vm, op, copyConflict("copy inventory absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	if op, err = s.checkCopyLocked(opID, b, domain.OpRunning); err != nil {
		return
	}
	vm = b.VM
	vm.ImportedInventory = inventory
	vm.Version++
	if err = s.putVMTx(vm); err != nil {
		return
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=?`, vm.VmID, opID); err != nil {
		return
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage='done',updated_at=? WHERE operation_id=?`, string(domain.OpSucceeded), now, opID); err != nil {
		return
	}
	raw, _ := json.Marshal(vm)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, "copy_prepared", string(raw), now); err != nil {
		return
	}
	if s.FailNextCommit != nil {
		err = s.FailNextCommit
		s.FailNextCommit = nil
		return
	}
	_, err = s.db.Exec(`COMMIT`)
	op.Status = domain.OpSucceeded
	op.Stage = "done"
	op.UpdatedAt = now
	return
}
func (s *Store) PreparedCopyVM(opID string) (vm domain.VmRecord, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var raw string
	err = s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='copy_prepared' ORDER BY id LIMIT 1`, opID).Scan(&raw)
	if err == sql.ErrNoRows {
		return vm, copyConflict("copy completion receipt absent")
	}
	if err == nil {
		err = json.Unmarshal([]byte(raw), &vm)
	}
	return
}
