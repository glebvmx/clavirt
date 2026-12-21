package store

import (
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
)

const RecoveryRetainingTarget = "recovery_retaining_target"
const RecoveryRetainedIntentEvent = "recovery_retained_target_intent"
const RecoveryRetainedResultEvent = "recovery_retained_target_absent"

// Preserved original definition, not absence and not permission to boot it.
// DATA and NVRAM must never be deleted by this registration-only operation.
type RecoveryRetainedTargetIntent struct {
	Schema          int    `json:"schema"`
	PlanSHA256      string `json:"plan_sha256"`
	HandoffSHA256   string `json:"handoff_sha256"`
	InventorySHA256 string `json:"inventory_sha256"`
	LocalHostUUID   string `json:"local_host_uuid"`
	UUID            string `json:"uuid"`
	Name            string `json:"name"`
	DomainXML       string `json:"domain_xml"`
	DomainSHA256    string `json:"domain_sha256"`
	State           string `json:"state"`
	Persistent      bool   `json:"persistent"`
	Autostart       bool   `json:"autostart"`
	AutostartOnce   bool   `json:"autostart_once"`
}
type RecoveryRetainedTargetResult struct {
	Schema        int    `json:"schema"`
	IntentSHA256  string `json:"intent_sha256"`
	LocalHostUUID string `json:"local_host_uuid"`
	UUID          string `json:"uuid"`
	Name          string `json:"name"`
	Absent        bool   `json:"absent"`
}

func (i RecoveryRetainedTargetIntent) Validate(p RestoreRecoveryPlan, b RestoreBinding, h RecoverySourceHandoff) error {
	if err := h.Validate(p, b); err != nil {
		return err
	}
	return i.ValidateScope(p, b, RecoveryProofSHA256(h))
}

// Shape/scope validation for a bounded native worker; caller validates the
// actual immutable handoff journal under the primary execution guard.
func (i RecoveryRetainedTargetIntent) ValidateScope(p RestoreRecoveryPlan, b RestoreBinding, handoffSHA string) error {
	if err := p.Validate(p.OperationID, b); err != nil {
		return err
	}
	v := b.CurrentOwner.SourceVM
	if !backupHash.MatchString(handoffSHA) || i.Schema != 1 || i.PlanSHA256 != RestoreRecoveryPlanSHA256(p) || i.HandoffSHA256 != handoffSHA || !backupHash.MatchString(i.InventorySHA256) || i.LocalHostUUID != p.Destination.HostUUID || i.UUID != v.LibvirtUUID || i.Name != v.LibvirtName || i.DomainSHA256 != RecoveryProofSHA256Raw(i.DomainXML) || len(i.DomainXML) > 4<<20 || i.State != "shutoff" || !i.Persistent || i.Autostart || i.AutostartOnce {
		return restoreError("retained target is not the exact bound cold identity")
	}
	var def struct {
		Name string     `xml:"name"`
		UUID string     `xml:"uuid"`
		TPM  []struct{} `xml:"devices>tpm"`
	}
	if xml.Unmarshal([]byte(i.DomainXML), &def) != nil || def.Name != i.Name || def.UUID != i.UUID || len(def.TPM) != 0 {
		return restoreError("retained target XML identity/TPM unsupported")
	}
	if _, err := canonicalRestoreXML(i.DomainXML); err != nil {
		return err
	}
	matched, err := RecoveryRetainedInventorySHA(b, i.DomainSHA256)
	if err != nil {
		return err
	}
	if matched != i.InventorySHA256 {
		return restoreError("retained inventory binding changed")
	}
	return nil
}
func RecoveryRetainedInventorySHA(b RestoreBinding, xmlSHA string) (string, error) {
	v := b.CurrentOwner.SourceVM
	matches := 0
	hash := ""
	for _, raw := range v.RetainedImportInventories {
		var inv importvm.Preview
		if json.Unmarshal(raw, &inv) != nil {
			return "", restoreError("corrupt retained inventory")
		}
		if inv.UUID == v.LibvirtUUID && inv.Name == v.LibvirtName && inv.XMLSHA256 == xmlSHA {
			matches++
			hash = RecoveryProofSHA256(raw)
		}
	}
	if matches != 1 {
		return "", restoreError("retained definition lacks one exact original inventory")
	}
	return hash, nil
}
func (r RecoveryRetainedTargetResult) Validate(i RecoveryRetainedTargetIntent) error {
	if r.Schema != 1 || r.IntentSHA256 != RecoveryProofSHA256(i) || r.LocalHostUUID != i.LocalHostUUID || r.UUID != i.UUID || r.Name != i.Name || !r.Absent {
		return restoreError("retained registration outcome not exact native absence")
	}
	return nil
}
func (s *Store) retainedAuditLocked(id, event string, out any) error {
	rows, err := s.db.Query(`SELECT substr(payload,1,5242881) FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 2`, id, event)
	if err != nil {
		return err
	}
	var raw string
	n := 0
	for rows.Next() {
		n++
		if err = rows.Scan(&raw); err != nil {
			rows.Close()
			return err
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	if n != 1 || len(raw) > 5<<20 || json.Unmarshal([]byte(raw), out) != nil {
		return restoreError("ambiguous/corrupt retained target audit")
	}
	return nil
}
func (s *Store) recoveryRetainedIntentLocked(id string) (RecoveryRetainedTargetIntent, error) {
	var i RecoveryRetainedTargetIntent
	if err := s.retainedAuditLocked(id, RecoveryRetainedIntentEvent, &i); err != nil {
		return i, err
	}
	p, err := s.restoreRecoveryPlanLocked(id)
	if err != nil {
		return i, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return i, err
	}
	h, err := s.recoverySourceHandoffLocked(id)
	if err != nil {
		return i, err
	}
	return i, i.Validate(p, b, h)
}
func (s *Store) RecoveryRetainedTargetIntent(id string) (RecoveryRetainedTargetIntent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryRetainedIntentLocked(id)
}
func (s *Store) recoveryRetainedResultLocked(id string) (RecoveryRetainedTargetResult, error) {
	var r RecoveryRetainedTargetResult
	if err := s.retainedAuditLocked(id, RecoveryRetainedResultEvent, &r); err != nil {
		return r, err
	}
	i, err := s.recoveryRetainedIntentLocked(id)
	if err != nil {
		return r, err
	}
	op, err := s.getOperationLocked(id)
	if err != nil {
		return r, err
	}
	if op.Stage == RecoveryRetainingTarget {
		return r, restoreError("retained result contradicts unresolved parent phase")
	}
	return r, r.Validate(i)
}
func (s *Store) RecoveryRetainedTargetResult(id string) (RecoveryRetainedTargetResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryRetainedResultLocked(id)
}
func (s *Store) BeginRecoveryRetainedTarget(id string, p RestoreRecoveryPlan, i RecoveryRetainedTargetIntent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	if prior, e := s.recoveryRetainedIntentLocked(id); e == nil {
		if !backupSame(prior, i) {
			return restoreError("retained target intent immutable")
		}
		if _, e = s.recoveryRetainedResultLocked(id); e == nil {
			return restoreError("retained target already resolved")
		} else if e != sql.ErrNoRows {
			return e
		}
		if op.Stage != RecoveryRetainingTarget || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
			return restoreError("retained target outcome unknown in another phase")
		}
	} else if e != sql.ErrNoRows {
		return e
	} else {
		if err = s.checkRecoveryPlanLocked(id, p); err != nil {
			return err
		}
		var advanced int
		if err = s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=? AND event NOT IN (?,?,?)`, id, RestoreBindingEvent, RestoreRecoveryPlanEvent, RecoverySourceHandoffEvent).Scan(&advanced); err != nil {
			return err
		}
		if advanced != 0 {
			return restoreError("retained target registration cannot change after recovery IO")
		}
		b, err := s.restoreBindingLocked(id)
		if err != nil {
			return err
		}
		h, err := s.recoverySourceHandoffLocked(id)
		if err != nil {
			return err
		}
		if err = i.Validate(p, b, h); err != nil {
			return err
		}
		raw, _ := json.Marshal(i)
		if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RecoveryRetainedIntentEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
			return err
		}
	}
	if err = s.checkRecoveryOwnerLocked(id, p, op.Status, op.Stage); err != nil {
		return err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=NULL,error_message=NULL,updated_at=? WHERE operation_id=?`, string(domain.OpRunning), RecoveryRetainingTarget, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	done = true
	return nil
}
func (s *Store) CheckRecoveryRetainedTarget(id string, p RestoreRecoveryPlan) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	if _, err := s.recoveryRetainedIntentLocked(id); err != nil {
		return err
	}
	return s.checkRecoveryOwnerLocked(id, p, domain.OpRunning, RecoveryRetainingTarget)
}
func (s *Store) BlockRecoveryRetainedTarget(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	if op.Stage != RecoveryRetainingTarget {
		return restoreError("not a retained registration phase")
	}
	if op.Status == domain.OpBlocked {
		return nil
	}
	if op.Status != domain.OpRunning {
		return restoreError("retained registration not active")
	}
	result, err := s.db.Exec(`UPDATE operations SET status=?,error_code=?,error_message=?,updated_at=? WHERE operation_id=? AND status=? AND stage=?`, string(domain.OpBlocked), string(domain.CodeUnknownState), "retained registration outcome unknown; original XML, DATA and fence retained", float64(time.Now().UnixNano())/1e9, id, string(domain.OpRunning), RecoveryRetainingTarget)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return restoreError("retained registration phase changed")
	}
	return nil
}
func (s *Store) CommitRecoveryRetainedTarget(id string, p RestoreRecoveryPlan, r RecoveryRetainedTargetResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	i, err := s.recoveryRetainedIntentLocked(id)
	if err != nil {
		return err
	}
	if err = r.Validate(i); err != nil {
		return err
	}
	if prior, e := s.recoveryRetainedResultLocked(id); e == nil {
		if !backupSame(prior, r) {
			return restoreError("retained outcome immutable")
		}
		return nil
	} else if e != sql.ErrNoRows {
		return e
	}
	if err = s.checkRecoveryOwnerLocked(id, p, domain.OpRunning, RecoveryRetainingTarget); err != nil {
		return err
	}
	raw, _ := json.Marshal(r)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RecoveryRetainedResultEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=NULL,error_message=NULL,updated_at=? WHERE operation_id=?`, string(domain.OpBlocked), RestoreRecoveryBound, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	done = true
	return nil
}

func (s *Store) CheckRecoveryRetainedResume(id string, p RestoreRecoveryPlan) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	if _, err := s.recoveryRetainedIntentLocked(id); err != nil {
		return err
	}
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	if op.Stage != RecoveryRetainingTarget || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return restoreError("not a resumable retained registration phase")
	}
	return s.checkRecoveryOwnerLocked(id, p, op.Status, op.Stage)
}

// An inconsistent/partial auxiliary audit cannot be relabelled a ready bound
// plan. The owning registration worker uses its separate running-phase guard.
func (s *Store) checkRecoveryRetainedReadyLocked(id string) error {
	if _, err := s.recoveryRetainedIntentLocked(id); err == sql.ErrNoRows {
		var results int
		if err = s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=? AND event=?`, id, RecoveryRetainedResultEvent).Scan(&results); err != nil {
			return err
		}
		if results != 0 {
			return restoreError("retained registration result lacks preserved intent")
		}
		return nil
	} else if err != nil {
		return err
	}
	_, err := s.recoveryRetainedResultLocked(id)
	return err
}
