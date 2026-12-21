package store

import (
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// ResumeBlockedPower retains the existing fence and original intent. It never
// grants another operation a claim, clears a fence, or changes VM state/version.
func (s *Store) ResumeBlockedPower(vm domain.VmRecord, opID string, observation string) (domain.Operation, error) {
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
	if op.Status != domain.OpBlocked || (op.OpType != domain.OpStart && op.OpType != domain.OpStop) || (op.Stage != "ambiguous_host_outcome" && op.Stage != "reconcile_unknown") || op.VmID != vm.VmID {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "power operation is not resumable"}
	}
	if op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version {
		return op, &policy.Error{Code: domain.CodeOCC, Message: "power intent version mismatch"}
	}
	current, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, vm.VmID))
	if err != nil {
		return op, err
	}
	var fence string
	if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, vm.VmID).Scan(&fence); err != nil {
		return op, err
	}
	if fence != opID || current.Version != vm.Version || current.State != vm.State || current.Name != vm.Name || vm.LibvirtUUID == "" || current.LibvirtUUID != vm.LibvirtUUID || current.NodeID != vm.NodeID {
		return op, &policy.Error{Code: domain.CodeOCC, Message: "power fence or VM identity changed"}
	}
	stage := "host_start"
	if op.OpType == domain.OpStop {
		stage = "host_stop"
	}
	now := float64(time.Now().UnixNano()) / 1e9
	res, err := s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=? WHERE operation_id=? AND status=? AND stage=?`, string(domain.OpRunning), stage, now, opID, string(domain.OpBlocked), op.Stage)
	if err != nil {
		return op, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "power resume CAS lost race"}
	}
	audit, err := json.Marshal(map[string]any{"observation": json.RawMessage(observation), "previous_error_code": op.ErrorCode, "previous_error_message": op.ErrorMessage, "fence_retained": true})
	if err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, "power_resume", string(audit), now); err != nil {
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
	op.Status, op.Stage, op.UpdatedAt = domain.OpRunning, stage, now
	return op, nil
}
