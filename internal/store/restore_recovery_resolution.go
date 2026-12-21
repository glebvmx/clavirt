package store

import (
	"database/sql"
	"encoding/json"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const RecoveryResolving = "recovery_resolving"
const RecoveryResolutionIntentEvent = "recovery_resolution_intent"
const RecoveryResolutionEvent = "recovery_resolution_committed"

type RecoveryResolutionProof struct {
	HandoffSHA256       string          `json:"handoff_sha256,omitempty"`
	Schema              int             `json:"schema"`
	Mode                string          `json:"mode"`
	PlanSHA256          string          `json:"plan_sha256"`
	TargetSHA256        string          `json:"target_sha256,omitempty"`
	IntentSHA256        string          `json:"intent_sha256,omitempty"`
	LocalHostUUID       string          `json:"local_host_uuid"`
	TargetAbsent        bool            `json:"target_absent"`
	TargetCold          bool            `json:"target_cold"`
	TargetBytesVerified bool            `json:"target_bytes_verified"`
	DomainXML           string          `json:"domain_xml,omitempty"`
	SourceNativeJSON    json.RawMessage `json:"source_native_json"`
}
type RecoveryResolutionReceipt struct {
	Schema      int                     `json:"schema"`
	OperationID string                  `json:"operation_id"`
	Mode        string                  `json:"mode"`
	OriginalVM  domain.VmRecord         `json:"original_vm"`
	ResultVM    domain.VmRecord         `json:"result_vm"`
	Proof       RecoveryResolutionProof `json:"proof"`
}

func (p RecoveryResolutionProof) Validate(plan RestoreRecoveryPlan, b RestoreBinding, input *RestoreRecoveryInputs, target *RestoreTargetReceipt, intent *RecoveryDefinitionIntent) error {
	if err := plan.Validate(plan.OperationID, b); err != nil {
		return err
	}
	if (p.Schema != 1 && p.Schema != 2) || (p.Schema == 1 && p.HandoffSHA256 != "") || (p.Schema == 2 && (!backupHash.MatchString(p.HandoffSHA256) || p.Mode != RestoreComplete)) || (p.Mode != RestoreComplete && p.Mode != RestoreAbort) || p.PlanSHA256 != RestoreRecoveryPlanSHA256(plan) || p.LocalHostUUID != plan.Destination.HostUUID {
		return restoreError("recovery resolution plan/local host/direction differ")
	}
	if input != nil && input.HandoffSHA256 != p.HandoffSHA256 {
		return restoreError("recovery resolution source mode changed")
	}
	meta := ""
	if input != nil {
		meta = input.Artifacts.CurrentMetadataSHA256
	}
	if err := validateRecoveryColdSource(b, p.SourceNativeJSON, meta); err != nil {
		return err
	}
	if input == nil {
		var source struct {
			XML string `json:"domain_xml"`
		}
		if json.Unmarshal(p.SourceNativeJSON, &source) != nil {
			return restoreError("missing recovery source proof")
		}
		if err := VerifyRestoreOriginalInventory(b, source.XML); err != nil {
			return err
		}
	}
	if target != nil {
		if p.TargetSHA256 != RestoreTargetSHA256(*target) {
			return restoreError("resolution target changed")
		}
	} else if p.TargetSHA256 != "" {
		return restoreError("resolution has unselected target")
	}
	if intent != nil {
		if p.IntentSHA256 != RecoveryProofSHA256(*intent) {
			return restoreError("resolution definition intent changed")
		}
	} else if p.IntentSHA256 != "" {
		return restoreError("resolution has unselected definition")
	}
	if p.Mode == RestoreAbort {
		if !p.TargetAbsent || p.TargetCold || p.TargetBytesVerified || p.DomainXML != "" {
			return restoreError("abort lacks exact target absence")
		}
		return nil
	}
	if input == nil || target == nil || intent == nil || p.TargetAbsent || !p.TargetCold || !p.TargetBytesVerified {
		return restoreError("completion lacks input/definition/cold byte proof")
	}
	return CompareRestoreDefinitionXML(target.DomainXML, p.DomainXML)
}
func (s *Store) recoveryResolutionModeLocked(id string) (string, error) {
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RecoveryResolutionIntentEvent).Scan(&raw); err != nil {
		return "", err
	}
	var p struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return "", err
	}
	if p.Mode != RestoreComplete && p.Mode != RestoreAbort {
		return "", restoreError("invalid recovery direction")
	}
	return p.Mode, nil
}
func (s *Store) RecoveryResolutionMode(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryResolutionModeLocked(id)
}
func (s *Store) recoveryResolutionLocked(id string) (RecoveryResolutionReceipt, error) {
	var r RecoveryResolutionReceipt
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RecoveryResolutionEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	op, err := s.getOperationLocked(id)
	if err != nil {
		return r, err
	}
	status, stage := domain.OpSucceeded, "recovery_committed"
	if r.Mode == RestoreAbort {
		status, stage = domain.OpResolved, "recovery_aborted"
	} else if r.Mode != RestoreComplete {
		return r, restoreError("invalid recovery terminal direction")
	}
	if r.Schema != 1 || r.OperationID != id || r.OriginalVM.VmID != r.ResultVM.VmID || op.OpType != domain.OpColdRestore || op.VmID != r.OriginalVM.VmID || op.Status != status || op.Stage != stage || (r.Mode == RestoreComplete && r.ResultVM.Version != r.OriginalVM.Version+1) || (r.Mode == RestoreAbort && !reflect.DeepEqual(r.ResultVM, r.OriginalVM)) {
		return r, restoreError("recovery terminal receipt/operation differ")
	}
	return r, nil
}
func (s *Store) RecoveryResolution(id string) (RecoveryResolutionReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryResolutionLocked(id)
}
func (s *Store) BeginRecoveryResolution(id string, p RestoreRecoveryPlan, mode string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if mode != RestoreComplete && mode != RestoreAbort {
		return op, restoreError("invalid recovery resolution")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	if prior, e := s.recoveryResolutionLocked(id); e == nil {
		if prior.Mode != mode {
			return op, restoreError("recovery terminal direction differs")
		}
		return op, nil
	} else if e != sql.ErrNoRows {
		return op, e
	}
	if op.Stage != RestoreRecoveryBound && op.Stage != RecoveryResolving {
		return op, restoreError("not a recovery resolution stage")
	}
	if err = s.checkRecoveryOwnerLocked(id, p, domain.OpBlocked, op.Stage); err != nil {
		return op, err
	}
	if h, e := s.recoverySourceHandoffLocked(id); e == nil {
		if mode != RestoreComplete || h.OperationID != id {
			return op, restoreError("sealed source handoff cannot return authority to the old owner")
		}
	} else if e != sql.ErrNoRows {
		return op, e
	}
	prior, e := s.recoveryResolutionModeLocked(id)
	if e == nil {
		if prior != mode {
			return op, restoreError("recovery resolution direction immutable")
		}
	} else if e != sql.ErrNoRows {
		return op, e
	} else {
		if op.Stage != RestoreRecoveryBound {
			return op, restoreError("recovery direction missing")
		}
		if mode == RestoreComplete {
			if _, e = s.recoveryDefinitionLocked(id); e != nil {
				return op, e
			}
			r, e := s.recoveryTargetLocked(id)
			if e != nil {
				return op, e
			}
			if copied, e := s.restoreCopyVerifiedLocked(id, r); e != nil {
				return op, e
			} else if !copied {
				return op, restoreError("recovery completion lacks verified copy")
			}
		}
		raw, _ := json.Marshal(struct {
			Mode string `json:"mode"`
		}{mode})
		if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RecoveryResolutionIntentEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
			return op, err
		}
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=NULL,error_message=NULL,updated_at=? WHERE operation_id=?`, string(domain.OpRunning), RecoveryResolving, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return op, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, err
	}
	done = true
	return s.getOperationLocked(id)
}
func (s *Store) CheckRecoveryResolution(id string, p RestoreRecoveryPlan, mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	if err := s.checkRecoveryOwnerLocked(id, p, domain.OpRunning, RecoveryResolving); err != nil {
		return err
	}
	actual, err := s.recoveryResolutionModeLocked(id)
	if err != nil {
		return err
	}
	if actual != mode {
		return restoreError("recovery direction changed")
	}
	return nil
}
func (s *Store) BlockRecoveryResolution(id string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	if op.OpType != domain.OpColdRestore || op.Stage != RecoveryResolving {
		return op, restoreError("not a recovery resolution")
	}
	if op.Status == domain.OpBlocked {
		return op, nil
	}
	if op.Status != domain.OpRunning {
		return op, restoreError("recovery is not live")
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,error_code=?,error_message=?,updated_at=? WHERE operation_id=?`, string(domain.OpBlocked), string(domain.CodeUnknownState), "recovery resolver unavailable; source fence retained", float64(time.Now().UnixNano())/1e9, id); err != nil {
		return op, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, err
	}
	done = true
	return s.getOperationLocked(id)
}

// Pure transformation retains the actual old owner's inventory, never a
// fabricated target-owner snapshot. Host effects/proofs are checked by caller.
func BuildRecoveredVM(p RestoreRecoveryPlan, b RestoreBinding, r RestoreTargetReceipt, d RecoveryDefinitionReceipt) (domain.VmRecord, error) {
	if err := p.Validate(p.OperationID, b); err != nil {
		return domain.VmRecord{}, err
	}
	if r.NodeID != p.Destination.NodeID || r.HostUUID != p.Destination.HostUUID || r.Root != p.Destination.Root || r.Pool != p.Destination.Pool {
		return domain.VmRecord{}, restoreError("recovered target differs")
	}
	return buildRestoredVMAtNode(b, r, RestoreDefinitionReceipt{DomainXML: d.DomainXML, DomainSHA256: d.DomainSHA256}, p.Destination.NodeID)
}
func (s *Store) CommitRecoveryResolution(id string, p RestoreRecoveryPlan, proof RecoveryResolutionProof) (RecoveryResolutionReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out RecoveryResolutionReceipt
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return out, err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	actual, err := s.restoreRecoveryPlanLocked(id)
	if err != nil {
		return out, err
	}
	if !backupSame(actual, p) {
		return out, restoreError("recovery plan changed")
	}
	if prior, e := s.recoveryResolutionLocked(id); e == nil {
		if prior.Mode != proof.Mode {
			return out, restoreError("terminal recovery direction differs")
		}
		return prior, nil
	} else if e != sql.ErrNoRows {
		return out, e
	}
	if err = s.checkRecoveryOwnerLocked(id, p, domain.OpRunning, RecoveryResolving); err != nil {
		return out, err
	}
	mode, err := s.recoveryResolutionModeLocked(id)
	if err != nil {
		return out, err
	}
	if mode != proof.Mode {
		return out, restoreError("recovery proof direction differs")
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return out, err
	}
	var input *RestoreRecoveryInputs
	if x, e := s.recoveryInputsLocked(id); e == nil {
		input = &x
	} else if e != sql.ErrNoRows {
		return out, e
	}
	var target *RestoreTargetReceipt
	if x, e := s.recoveryTargetLocked(id); e == nil {
		target = &x
	} else if e != sql.ErrNoRows {
		return out, e
	}
	var intent *RecoveryDefinitionIntent
	if x, e := s.recoveryDefinitionIntentLocked(id); e == nil {
		intent = &x
	} else if e != sql.ErrNoRows {
		return out, e
	}
	if err = proof.Validate(p, b, input, target, intent); err != nil {
		return out, err
	}
	if err = s.checkRecoverySourceModeLocked(id, proof.HandoffSHA256, proof.SourceNativeJSON); err != nil {
		return out, err
	}
	current := b.CurrentOwner.SourceVM
	next := current
	status, stage := domain.OpResolved, "recovery_aborted"
	if mode == RestoreComplete {
		def, e := s.recoveryDefinitionLocked(id)
		if e != nil {
			return out, e
		}
		if err = CompareRestoreDefinitionXML(def.DomainXML, proof.DomainXML); err != nil {
			return out, err
		}
		def.DomainXML = proof.DomainXML
		def.DomainSHA256 = RecoveryProofSHA256Raw(proof.DomainXML)
		next, err = BuildRecoveredVM(p, b, *target, def)
		if err != nil {
			return out, err
		}
		if err = s.putVMTx(next); err != nil {
			return out, err
		}
		status, stage = domain.OpSucceeded, "recovery_committed"
	}
	res, err := s.db.Exec(`UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=? AND version=?`, current.VmID, id, next.Version)
	if err != nil {
		return out, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return out, restoreError("recovery fence/version changed")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=NULL,error_message=NULL,updated_at=? WHERE operation_id=?`, string(status), stage, now, id); err != nil {
		return out, err
	}
	out = RecoveryResolutionReceipt{Schema: 1, OperationID: id, Mode: mode, OriginalVM: current, ResultVM: next, Proof: proof}
	raw, _ := json.Marshal(out)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RecoveryResolutionEvent, string(raw), now); err != nil {
		return out, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return out, err
	}
	done = true
	return out, nil
}
