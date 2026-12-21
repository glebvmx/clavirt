package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

const RecoveryDefinitionIntentEvent = "recovery_definition_intent"
const RecoveryDefinitionEvent = "recovery_target_defined"

type RecoveryAbsenceProof struct {
	Schema       int    `json:"schema"`
	PlanSHA256   string `json:"plan_sha256"`
	TargetSHA256 string `json:"target_sha256"`
	HostUUID     string `json:"host_uuid"`
	UUID         string `json:"uuid"`
	Name         string `json:"name"`
	Absent       bool   `json:"absent"`
}
type RecoveryDefinitionIntent struct {
	Schema       int                  `json:"schema"`
	PlanSHA256   string               `json:"plan_sha256"`
	InputsSHA256 string               `json:"inputs_sha256"`
	TargetSHA256 string               `json:"target_sha256"`
	Absence      RecoveryAbsenceProof `json:"absence"`
}
type RecoveryDefinitionReceipt struct {
	Schema       int    `json:"schema"`
	IntentSHA256 string `json:"intent_sha256"`
	TargetSHA256 string `json:"target_sha256"`
	DomainXML    string `json:"domain_xml"`
	DomainSHA256 string `json:"domain_sha256"`
}

func RecoveryProofSHA256(v any) string {
	raw, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func (i RecoveryDefinitionIntent) Validate(p RestoreRecoveryPlan, b RestoreBinding, input RestoreRecoveryInputs, r RestoreTargetReceipt) error {
	if err := input.Validate(p, b); err != nil {
		return err
	}
	if err := r.ValidateRecovery(p.OperationID, p, b, input.Artifacts); err != nil {
		return err
	}
	a, v := i.Absence, b.CurrentOwner.SourceVM
	if i.Schema != 1 || i.PlanSHA256 != RestoreRecoveryPlanSHA256(p) || i.InputsSHA256 != RecoveryProofSHA256(input) || i.TargetSHA256 != RestoreTargetSHA256(r) || a.Schema != 1 || a.PlanSHA256 != i.PlanSHA256 || a.TargetSHA256 != i.TargetSHA256 || a.HostUUID != p.Destination.HostUUID || a.UUID != v.LibvirtUUID || a.Name != v.LibvirtName || !a.Absent {
		return restoreError("recovery definition lacks bound initial target absence")
	}
	return nil
}
func (d RecoveryDefinitionReceipt) Validate(i RecoveryDefinitionIntent, r RestoreTargetReceipt) error {
	if d.Schema != 1 || d.IntentSHA256 != RecoveryProofSHA256(i) || d.TargetSHA256 != RestoreTargetSHA256(r) || d.DomainSHA256 != RecoveryProofSHA256Raw(d.DomainXML) {
		return restoreError("recovery definition receipt differs")
	}
	return CompareRestoreDefinitionXML(r.DomainXML, d.DomainXML)
}
func RecoveryProofSHA256Raw(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func (s *Store) recoveryDefinitionIntentLocked(id string) (RecoveryDefinitionIntent, error) {
	var i RecoveryDefinitionIntent
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RecoveryDefinitionIntentEvent).Scan(&raw); err != nil {
		return i, err
	}
	if err := json.Unmarshal([]byte(raw), &i); err != nil {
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
	a, err := s.recoveryInputsLocked(id)
	if err != nil {
		return i, err
	}
	r, err := s.recoveryTargetLocked(id)
	if err != nil {
		return i, err
	}
	return i, i.Validate(p, b, a, r)
}
func (s *Store) RecoveryDefinitionIntent(id string) (RecoveryDefinitionIntent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryDefinitionIntentLocked(id)
}
func (s *Store) recoveryDefinitionLocked(id string) (RecoveryDefinitionReceipt, error) {
	var d RecoveryDefinitionReceipt
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RecoveryDefinitionEvent).Scan(&raw); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return d, err
	}
	i, err := s.recoveryDefinitionIntentLocked(id)
	if err != nil {
		return d, err
	}
	r, err := s.recoveryTargetLocked(id)
	if err != nil {
		return d, err
	}
	return d, d.Validate(i, r)
}
func (s *Store) RecoveryDefinition(id string) (RecoveryDefinitionReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryDefinitionLocked(id)
}
func (s *Store) PrepareRecoveryDefinitionIntent(id string, p RestoreRecoveryPlan, i RecoveryDefinitionIntent) error {
	return s.updateRecoveryDefinition(id, p, i, nil)
}
func (s *Store) RecordRecoveryDefinition(id string, p RestoreRecoveryPlan, d RecoveryDefinitionReceipt) error {
	return s.updateRecoveryDefinition(id, p, RecoveryDefinitionIntent{}, &d)
}
func (s *Store) updateRecoveryDefinition(id string, p RestoreRecoveryPlan, i RecoveryDefinitionIntent, d *RecoveryDefinitionReceipt) error {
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
	if err := s.checkRecoveryPlanLocked(id, p); err != nil {
		return err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return err
	}
	a, err := s.recoveryInputsLocked(id)
	if err != nil {
		return err
	}
	r, err := s.recoveryTargetLocked(id)
	if err != nil {
		return err
	}
	copied, err := s.restoreCopyVerifiedLocked(id, r)
	if err != nil {
		return err
	}
	if !copied {
		return restoreError("recovery definition requires verified target copy")
	}
	event := RecoveryDefinitionIntentEvent
	var payload any = i
	if d != nil {
		prior, err := s.recoveryDefinitionIntentLocked(id)
		if err != nil {
			return err
		}
		if err = d.Validate(prior, r); err != nil {
			return err
		}
		old, e := s.recoveryDefinitionLocked(id)
		if e == nil {
			if !backupSame(old, *d) {
				return restoreError("recovery definition cannot be replaced")
			}
			return nil
		}
		if e != sql.ErrNoRows {
			return e
		}
		event, payload = RecoveryDefinitionEvent, *d
	} else {
		if err = i.Validate(p, b, a, r); err != nil {
			return err
		}
		old, e := s.recoveryDefinitionIntentLocked(id)
		if e == nil {
			if !backupSame(old, i) {
				return restoreError("recovery definition intent cannot be replaced")
			}
			return nil
		}
		if e != sql.ErrNoRows {
			return e
		}
	}
	raw, _ := json.Marshal(payload)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, event, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	done = true
	return nil
}
