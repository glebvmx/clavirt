package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"time"
)

const OpGuestDNS domain.OpType = "guest_dns"

// ClaimGuestDNS is the only recovery admission for this operation. It keeps
// the original intent/version and never clears a claim or completes host work.
func (s *Store) ClaimGuestDNS(vm domain.VmRecord, id, payload string) (domain.Operation, error) {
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
	if op.OpType != OpGuestDNS || op.Stage != "guest_dns" || op.VmID != vm.VmID || op.Payload != payload || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version || (op.Status != domain.OpPending && op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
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
	if current.Version != vm.Version || current.State != domain.VmActive || current.NodeID != vm.NodeID || current.LibvirtUUID != vm.LibvirtUUID || current.Name != vm.Name || (fence != "" && fence != id) {
		return op, fmt.Errorf("guest claim identity/version/state changed")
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
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, id, "guest_dns_claim", string(audit), now); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status='running',stage='guest_dns',updated_at=? WHERE operation_id=?`, now, id); err != nil {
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
	op.Status, op.Stage, op.UpdatedAt = domain.OpRunning, "guest_dns", now
	return op, nil
}

// ClaimGuestDNSRollback records the rollback direction before any guest effect.
// A replay after this transition may only verify the old state.
func (s *Store) ClaimGuestDNSRecovery(vm domain.VmRecord, id, payload, rollbackToken, direction string, verify bool) (domain.Operation, error) {
	if direction != "rollback" && direction != "abort_before" {
		return domain.Operation{}, fmt.Errorf("invalid guest DNS recovery direction")
	}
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
	stage := "guest_dns"
	if verify {
		stage = "guest_dns_" + direction
	}
	if op.OpType != OpGuestDNS || op.Stage != stage || op.VmID != vm.VmID || op.Payload != payload || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, fmt.Errorf("guest DNS rollback intent differs or is terminal")
	}
	if rollbackToken == "" || rollbackToken == op.ClientToken {
		return op, fmt.Errorf("guest DNS rollback needs a separate intent token")
	}
	tokenHash := fmt.Sprintf("%x", sha256.Sum256([]byte(rollbackToken)))
	var priorToken string
	err = s.db.QueryRow(`SELECT json_extract(payload,'$.token_sha256') FROM operation_audit WHERE operation_id=? AND event=?`, id, "guest_dns_"+direction+"_intent").Scan(&priorToken)
	if verify {
		if err != nil || priorToken != tokenHash {
			return op, fmt.Errorf("guest DNS rollback intent token differs")
		}
	} else {
		if err == nil {
			return op, fmt.Errorf("guest DNS rollback intent already exists")
		}
		if err != sql.ErrNoRows {
			return op, err
		}
		var exists bool
		if err = s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM operations WHERE client_token=? UNION ALL SELECT 1 FROM operation_audit WHERE event IN ('guest_dns_rollback_intent','guest_dns_abort_before_intent') AND json_extract(payload,'$.token_sha256')=?)`, rollbackToken, tokenHash).Scan(&exists); err != nil || exists {
			return op, fmt.Errorf("guest DNS rollback token unavailable or reused")
		}
		encoded, marshalErr := json.Marshal(map[string]string{"token_sha256": tokenHash})
		if marshalErr != nil {
			return op, marshalErr
		}
		if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, id, "guest_dns_"+direction+"_intent", string(encoded), float64(time.Now().UnixNano())/1e9); err != nil {
			return op, err
		}
	}
	current, err := s.getVMLocked(vm.VmID)
	if err != nil {
		return op, err
	}
	var fence string
	if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, vm.VmID).Scan(&fence); err != nil {
		return op, err
	}
	if current.Version != vm.Version || current.State != domain.VmActive || current.NodeID != vm.NodeID || current.LibvirtUUID != vm.LibvirtUUID || current.Name != vm.Name || current.Mac != vm.Mac || fence != id {
		return op, fmt.Errorf("guest DNS rollback fence or VM identity changed")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, id, "guest_dns_"+direction+"_claim", fmt.Sprintf(`{"verify":%t}`, verify), now); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status='running',stage=?,updated_at=? WHERE operation_id=?`, "guest_dns_"+direction, now, id); err != nil {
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
	op.Status, op.Stage, op.UpdatedAt = domain.OpRunning, "guest_dns_"+direction, now
	return op, nil
}

// CheckGuestDNSRollbackToken confirms a replay refers to the recorded intent.
func (s *Store) CheckGuestDNSRecoveryToken(id, token, direction string) error {
	if direction != "rollback" && direction != "abort_before" {
		return fmt.Errorf("invalid guest DNS recovery direction")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tokenHash := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
	var saved string
	if err := s.db.QueryRow(`SELECT json_extract(payload,'$.token_sha256') FROM operation_audit WHERE operation_id=? AND event=?`, id, "guest_dns_"+direction+"_intent").Scan(&saved); err != nil || saved != tokenHash {
		return fmt.Errorf("guest DNS rollback intent token differs")
	}
	return nil
}
