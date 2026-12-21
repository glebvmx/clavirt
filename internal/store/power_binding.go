package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const PowerNodeBindingEvent = "power_node_binding"

type PowerNodeBinding struct {
	NodeID      string `json:"node_id"`
	HostUUID    string `json:"host_uuid"`
	LibvirtUUID string `json:"libvirt_uuid"`
	Name        string `json:"name"`
}

func (s *Store) PowerBinding(opID string) (PowerNodeBinding, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.powerBindingLocked(opID)
}

func (s *Store) powerBindingLocked(opID string) (PowerNodeBinding, bool, error) {
	var b PowerNodeBinding
	var raw string
	err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, PowerNodeBindingEvent).Scan(&raw)
	if err == sql.ErrNoRows {
		return b, false, nil
	}
	if err != nil {
		return b, false, err
	}
	err = json.Unmarshal([]byte(raw), &b)
	return b, true, err
}

// ClaimPowerVMOp binds the observed backend identity and current VM identity in
// the SAME transaction as the fence. Operation payload stays immutable for replay.
func (s *Store) ClaimPowerVMOp(vm domain.VmRecord, opID string, expectedVersion int, hostUUID string) error {
	b := PowerNodeBinding{NodeID: vm.NodeID, HostUUID: hostUUID, LibvirtUUID: vm.LibvirtUUID, Name: vm.Name}
	return s.claimVMOp(vm.VmID, opID, expectedVersion, &b)
}

func (s *Store) bindPowerLocked(vmID, opID string, expectedVersion int, b PowerNodeBinding) error {
	current, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, vmID))
	if err != nil {
		return err
	}
	if current.NodeID != b.NodeID || current.LibvirtUUID != b.LibvirtUUID || current.Name != b.Name || b.LibvirtUUID == "" {
		return &policy.Error{Code: domain.CodeOwnership, Message: "power node or physical VM identity changed before claim"}
	}
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return err
	}
	if op.VmID != vmID || (op.OpType != domain.OpStart && op.OpType != domain.OpStop) || (op.Status != domain.OpRunning && op.Status != domain.OpPending) || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != expectedVersion {
		return &policy.Error{Code: domain.CodeConflict, Message: "power claim does not match operation intent"}
	}
	old, found, err := s.powerBindingLocked(opID)
	if err != nil {
		return err
	}
	if found {
		if old != b {
			return &policy.Error{Code: domain.CodeOwnership, Message: "power backend differs from durable binding"}
		}
		return nil
	}
	if current.SubnetID != "" {
		if s.project == nil || b.HostUUID != s.project.HostUUID {
			return sgError(domain.CodeOwnership, "subnet power requires the project host pin")
		}
		if err := s.advanceProjectSchemaLocked(projectVPCPolicySchemaVersion, true); err != nil {
			return err
		}
		if err := s.appendLiveAuditLocked(opID, "project_subnet_power", b); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, PowerNodeBindingEvent, string(raw), float64(time.Now().UnixNano())/1e9)
	return err
}
