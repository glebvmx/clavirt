package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

func (s *Store) importVMsLocked() ([]domain.VmRecord, error) {
	rows, err := s.db.Query(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.VmRecord
	for rows.Next() {
		vm, err := scanVM(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, vm)
	}
	return out, rows.Err()
}
func physicalVM(vms []domain.VmRecord, uuid string) (*domain.VmRecord, error) {
	var found *domain.VmRecord
	for _, vm := range vms {
		if vm.VmID == uuid && vm.LibvirtUUID != "" && vm.LibvirtUUID != uuid {
			return nil, &policy.Error{Code: domain.CodeConflict, Message: "journal identity belongs to a different physical UUID"}
		}
		if vm.LibvirtUUID == uuid || vm.VmID == uuid {
			if found != nil {
				return nil, &policy.Error{Code: domain.CodeConflict, Message: "physical UUID has multiple journal identities"}
			}
			copy := vm
			found = &copy
		}
	}
	return found, nil
}
func (s *Store) FindVMByPhysicalUUID(uuid string) (*domain.VmRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vms, err := s.importVMsLocked()
	if err != nil {
		return nil, err
	}
	return physicalVM(vms, uuid)
}

// CommitImport serializes namespace/OCC admission and read-only host validation
// with every platform writer. The builder MUST NOT call this Store (mutex/SQL
// transaction held). There are no host mutations to undo on rollback.
func (s *Store) CommitImport(uuid, token, payload string, expected int, build func(*domain.VmRecord, []domain.VmRecord) (domain.VmRecord, error)) (domain.VmRecord, domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var vm domain.VmRecord
	var op domain.Operation
	if token == "" || build == nil || expected < 0 {
		return vm, op, &policy.Error{Code: domain.CodeUsage, Message: "invalid import intent"}
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return vm, op, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		if prior.OpType != domain.OpImport || prior.Payload != payload {
			return vm, prior, &policy.Error{Code: domain.CodeConflict, Message: "client_token payload mismatch"}
		}
		if prior.Status != domain.OpSucceeded {
			return vm, prior, &policy.Error{Code: domain.CodeUnknownState, Message: "import result incomplete"}
		}
		var raw string
		if err = s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='import_committed' ORDER BY id DESC LIMIT 1`, prior.OperationID).Scan(&raw); err != nil {
			return vm, prior, err
		}
		if err = json.Unmarshal([]byte(raw), &vm); err != nil {
			return vm, prior, err
		}
		if _, err = s.db.Exec(`COMMIT`); err != nil {
			return vm, prior, err
		}
		committed = true
		return vm, prior, nil
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return vm, op, err
	}
	vms, err := s.importVMsLocked()
	if err != nil {
		return vm, op, err
	}
	current, err := physicalVM(vms, uuid)
	if err != nil {
		return vm, op, err
	}
	vmID := uuid
	if current == nil {
		if expected != 0 {
			return vm, op, &policy.Error{Code: domain.CodeOCC, Message: "new import requires expected_version=0"}
		}
	} else {
		vmID = current.VmID
		if current.Version != expected {
			return vm, op, &policy.Error{Code: domain.CodeOCC, Message: "vm version mismatch"}
		}
		if current.State != domain.VmStopped && current.State != domain.VmActive {
			return vm, op, &policy.Error{Code: domain.CodePolicyDeny, Message: "import cannot bypass lifecycle state"}
		}
		var fence sql.NullString
		if err = s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=?`, vmID).Scan(&fence); err != nil {
			return vm, op, err
		}
		if fence.Valid && fence.String != "" {
			return vm, op, &policy.Error{Code: domain.CodeConflict, Message: "vm operation fence held"}
		}
	}
	var busy int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE status IN ('pending','running','blocked') AND (vm_id=? OR op_type IN ('create','enroll','import','prepare_copy'))`, vmID).Scan(&busy); err != nil {
		return vm, op, err
	}
	if busy != 0 {
		return vm, op, &policy.Error{Code: domain.CodeConflict, Message: "namespace or VM operation in flight"}
	}
	vm, err = build(current, vms)
	if err != nil {
		return vm, op, err
	}
	if vm.VmID != vmID || vm.LibvirtUUID != uuid || vm.NodeID == "" || len(vm.ImportedInventory) == 0 {
		return vm, op, &policy.Error{Code: domain.CodeInternal, Message: "import builder identity mismatch"}
	}
	if current != nil && vm.DataProtected != current.DataProtected {
		return vm, op, &policy.Error{Code: domain.CodeInternal, Message: "import cannot change DataProtected"}
	}
	if current == nil && !vm.DataProtected {
		return vm, op, &policy.Error{Code: domain.CodeInternal, Message: "new import requires DataProtected"}
	}
	conflict, err := s.findReservationConflictTx(vm.Name, vm.IP, vm.VmID)
	if err != nil {
		return vm, op, err
	}
	if conflict != nil {
		return vm, op, &policy.Error{Code: domain.CodeConflict, Message: "name or IP already reserved"}
	}
	vm.Version = expected + 1
	if err = s.putVMTx(vm); err != nil {
		return vm, op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	op = domain.Operation{OperationID: fmt.Sprintf("op-import-%d", time.Now().UnixNano()), OpType: domain.OpImport, VmID: vmID, Status: domain.OpSucceeded, Stage: "done", CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &expected, ClientToken: token, Payload: payload}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token) VALUES (?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), vmID, string(op.Status), op.Stage, now, now, expected, payload, token); err != nil {
		return vm, op, err
	}
	raw, err := json.Marshal(vm)
	if err != nil {
		return vm, op, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, op.OperationID, "import_committed", string(raw), now); err != nil {
		return vm, op, err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		return vm, op, err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return vm, op, err
	}
	committed = true
	return vm, op, nil
}
