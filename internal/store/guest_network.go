package store

import (
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"reflect"
	"time"
)

const OpGuestNetwork domain.OpType = "guest_network"

// ClaimGuestNetwork is the only recovery admission for this operation. It keeps
// the original intent/version and never clears a claim or completes host work.
func (s *Store) ClaimGuestNetwork(vm domain.VmRecord, id, payload string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	done := false
	defer func() {
		if !done {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	var binding struct {
		StaticAssignment *securitygroup.IPGrant `json:"static_assignment"`
	}
	if err = json.Unmarshal([]byte(payload), &binding); err != nil {
		return op, err
	}
	if binding.StaticAssignment == nil {
		if err = s.requireNoIPReservationLocked(vm.VmID); err != nil {
			return op, err
		}
	}
	if op.OpType != OpGuestNetwork || op.Stage != "guest_network" || op.VmID != vm.VmID || op.Payload != payload || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version || (op.Status != domain.OpPending && op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, fmt.Errorf("guest intent differs or is terminal")
	}
	current, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, vm.VmID))
	if err != nil {
		return op, err
	}
	var fence string
	if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, vm.VmID).Scan(&fence); err != nil {
		return op, err
	}
	if current.Version != vm.Version || current.State != domain.VmActive || !current.DataProtected || current.NodeID != vm.NodeID || current.LibvirtUUID != vm.LibvirtUUID || current.Name != vm.Name || (fence != "" && fence != id) {
		return op, fmt.Errorf("guest claim identity/version/state changed")
	}
	if binding.StaticAssignment != nil {
		if err = s.guestNetworkIPAssignmentLocked(current, *binding.StaticAssignment); err != nil {
			return op, err
		}
	}
	var count int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE vm_id=? AND status='blocked' AND operation_id<>?`, vm.VmID, id).Scan(&count); err != nil {
		return op, err
	}
	if count != 0 {
		return op, fmt.Errorf("another blocked intent")
	}
	if op.Status != domain.OpPending && fence != id {
		return op, fmt.Errorf("guest recovery requires original fence")
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, id, vm.VmID); err != nil {
		return op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	audit, _ := json.Marshal(map[string]any{"previous_status": op.Status, "fence_retained": fence == id, "version": vm.Version})
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, id, "guest_network_claim", string(audit), now); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status='running',stage='guest_network',updated_at=? WHERE operation_id=?`, now, id); err != nil {
		return op, err
	}
	if s.FailNextCommit != nil {
		err = s.FailNextCommit
		s.FailNextCommit = nil
		return op, err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return op, err
	}
	done = true
	op.Status, op.Stage, op.UpdatedAt = domain.OpRunning, "guest_network", now
	return op, nil
}

// Static guest publication only converges the already committed address; it
// cannot reserve/release/renumber or borrow another VM's assignment.
func (s *Store) guestNetworkIPAssignmentLocked(vm domain.VmRecord, g securitygroup.IPGrant) error {
	if _, err := g.Validate(); err != nil {
		return err
	}
	receipt, err := s.ipReservationLocked(vm.VmID)
	if err != nil {
		return err
	}
	if receipt == nil || receipt.Grant != g {
		return fmt.Errorf("static guest network requires exact committed IP receipt")
	}
	if g.VMID != vm.VmID || g.UUID != vm.LibvirtUUID || g.NodeID != vm.NodeID || g.MAC != vm.Mac {
		return fmt.Errorf("static guest network receipt identity differs")
	}
	return s.checkIPReservationLocked(vm)
}
func (s *Store) CheckGuestNetworkIPAssignment(vm domain.VmRecord, g securitygroup.IPGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	current, _, err := s.backupVMAndFenceLocked(vm.VmID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, vm) {
		return fmt.Errorf("static guest network snapshot changed")
	}
	return s.guestNetworkIPAssignmentLocked(current, g)
}
