package store

import (
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"time"
)

const OpBootPolicy domain.OpType = "boot_policy"

// ClaimBootPolicy is the only recovery admission for this operation. It keeps
// the original intent/version and never clears a claim or completes host work.
func (s *Store) ClaimBootPolicy(vm domain.VmRecord, id, payload string) (domain.Operation, error) {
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
	if err := s.requireNoIPReservationLocked(vm.VmID); err != nil {
		return op, err
	}
	if op.OpType != OpBootPolicy || op.Stage != "boot_policy" || op.VmID != vm.VmID || op.Payload != payload || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version || (op.Status != domain.OpPending && op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, fmt.Errorf("boot policy intent differs or is terminal")
	}
	current, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, vm.VmID))
	if err != nil {
		return op, err
	}
	var fence string
	if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, vm.VmID).Scan(&fence); err != nil {
		return op, err
	}
	if current.Version != vm.Version || (vm.State != domain.VmActive && vm.State != domain.VmStopped) || current.State != vm.State || !current.DataProtected || current.NodeID != vm.NodeID || current.LibvirtUUID != vm.LibvirtUUID || current.LibvirtName != vm.LibvirtName || current.Name != vm.Name || (fence != "" && fence != id) {
		return op, fmt.Errorf("boot policy claim identity/version/state changed")
	}
	var count int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE vm_id=? AND status='blocked' AND operation_id<>?`, vm.VmID, id).Scan(&count); err != nil {
		return op, err
	}
	if count != 0 {
		return op, fmt.Errorf("another blocked intent")
	}
	if op.Status != domain.OpPending && fence != id {
		return op, fmt.Errorf("boot policy recovery requires original fence")
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, id, vm.VmID); err != nil {
		return op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	audit, _ := json.Marshal(map[string]any{"previous_status": op.Status, "fence_retained": fence == id, "version": vm.Version})
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, id, "boot_policy_claim", string(audit), now); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status='running',stage='boot_policy',updated_at=? WHERE operation_id=?`, now, id); err != nil {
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
	op.Status, op.Stage, op.UpdatedAt = domain.OpRunning, "boot_policy", now
	return op, nil
}
