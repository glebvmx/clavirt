package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

const RecoverySourceHandoffEvent = "recovery_source_handoff_sealed"

// Prepared, one-way exclusion by the managed platform, NOT physical fencing.
// Native evidence is historical after sealing. The source journal must remain
// fenced and non-authoritative; neither timeout nor source API loss creates this.
type RecoverySourceHandoff struct {
	Schema           int             `json:"schema"`
	OperationID      string          `json:"operation_id"`
	PlanSHA256       string          `json:"plan_sha256"`
	SourceHostUUID   string          `json:"source_host_uuid"`
	MetadataSHA256   string          `json:"metadata_sha256"`
	SourceNativeJSON json.RawMessage `json:"source_native_json"`
	SealedAt         string          `json:"sealed_at"`
}

func (h RecoverySourceHandoff) Validate(p RestoreRecoveryPlan, b RestoreBinding) error {
	if err := p.Validate(p.OperationID, b); err != nil {
		return err
	}
	if h.Schema != 1 || h.OperationID != p.OperationID || h.PlanSHA256 != RestoreRecoveryPlanSHA256(p) || h.SourceHostUUID != b.CurrentOwner.HostUUID || !backupHash.MatchString(h.MetadataSHA256) {
		return restoreError("source handoff identity/plan differ")
	}
	at, err := time.Parse(time.RFC3339Nano, h.SealedAt)
	if err != nil || at.IsZero() {
		return restoreError("source handoff timestamp absent")
	}
	if err = validateRecoveryColdSource(b, h.SourceNativeJSON, h.MetadataSHA256); err != nil {
		return err
	}
	var n struct {
		XML string `json:"domain_xml"`
	}
	if err = json.Unmarshal(h.SourceNativeJSON, &n); err != nil {
		return err
	}
	return VerifyRestoreOriginalInventory(b, n.XML)
}

func (s *Store) recoverySourceHandoffLocked(id string) (RecoverySourceHandoff, error) {
	var h RecoverySourceHandoff
	rows, err := s.db.Query(`SELECT substr(payload,1,5242881) FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 2`, id, RecoverySourceHandoffEvent)
	if err != nil {
		return h, err
	}
	var raw string
	count := 0
	for rows.Next() {
		count++
		if err = rows.Scan(&raw); err != nil {
			rows.Close()
			return h, err
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return h, err
	}
	if count == 0 {
		return h, sql.ErrNoRows
	}
	if count != 1 {
		return h, restoreError("ambiguous source handoff")
	}
	if len(raw) > 5<<20 || json.Unmarshal([]byte(raw), &h) != nil {
		return h, restoreError("invalid source handoff")
	}
	p, err := s.restoreRecoveryPlanLocked(id)
	if err != nil {
		return h, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return h, err
	}
	return h, h.Validate(p, b)
}

// Historical readback: does not authorize IO or prove the source is fresh.
func (s *Store) RecoverySourceHandoff(id string) (RecoverySourceHandoff, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoverySourceHandoffLocked(id)
}

// Called only by the protected native sealer after fresh local cold observation.
// It leaves the original operation, VM and every fence unchanged. A sealed
// handoff cannot be aborted back to the old owner by the ordinary recovery API.
func (s *Store) SealRecoverySource(id string, p RestoreRecoveryPlan, host, metadata string, native json.RawMessage) (RecoverySourceHandoff, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out RecoverySourceHandoff
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return out, err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkRecoveryPlanLocked(id, p); err != nil {
		return out, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return out, err
	}
	if prior, e := s.recoverySourceHandoffLocked(id); e == nil {
		if prior.SourceHostUUID != host || prior.MetadataSHA256 != metadata || !backupSame(prior.SourceNativeJSON, native) {
			return out, restoreError("source handoff immutable")
		}
		return prior, nil
	} else if e != sql.ErrNoRows {
		return out, e
	}
	var advanced int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=? AND event NOT IN (?,?)`, id, RestoreBindingEvent, RestoreRecoveryPlanEvent).Scan(&advanced); err != nil {
		return out, err
	}
	if advanced != 0 {
		return out, restoreError("cannot change an existing recovery evidence mode")
	}
	out = RecoverySourceHandoff{1, id, RestoreRecoveryPlanSHA256(p), host, metadata, append(json.RawMessage(nil), native...), time.Now().UTC().Format(time.RFC3339Nano)}
	if err = out.Validate(p, b); err != nil {
		return RecoverySourceHandoff{}, err
	}
	raw, _ := json.Marshal(out)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RecoverySourceHandoffEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return RecoverySourceHandoff{}, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return RecoverySourceHandoff{}, err
	}
	done = true
	return out, nil
}

func (s *Store) checkRecoverySourceModeLocked(id, hash string, native json.RawMessage) error {
	h, err := s.recoverySourceHandoffLocked(id)
	if err == sql.ErrNoRows {
		if hash != "" {
			return restoreError("handoff audit absent")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if hash != RecoveryProofSHA256(h) || !backupSame(native, h.SourceNativeJSON) {
		return restoreError("recovery source mode/evidence differs from sealed journal")
	}
	return nil
}
