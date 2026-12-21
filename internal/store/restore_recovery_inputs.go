package store

import (
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"time"
)

const RestoreRecoveryInputsEvent = "restore_recovery_inputs_verified"

// An observation under a live verifier lease, not permission to define or boot.
// Any later effect must revalidate authority and bytes. Schema 1 requires a
// fresh source; schema 2 explicitly binds historical platform-fenced handoff.
type RestoreRecoveryInputs struct {
	HandoffSHA256    string                 `json:"handoff_sha256,omitempty"`
	Schema           int                    `json:"schema"`
	PlanSHA256       string                 `json:"plan_sha256"`
	LocalHostUUID    string                 `json:"local_host_uuid"`
	Artifacts        RestoreArtifactReceipt `json:"artifacts"`
	SourceNativeJSON json.RawMessage        `json:"source_native_json"`
}

func (r RestoreRecoveryInputs) Validate(p RestoreRecoveryPlan, b RestoreBinding) error {
	if err := p.Validate(p.OperationID, b); err != nil {
		return err
	}
	if err := r.Artifacts.Validate(b); err != nil {
		return err
	}
	if (r.Schema != 1 && r.Schema != 2) || (r.Schema == 1 && r.HandoffSHA256 != "") || (r.Schema == 2 && !backupHash.MatchString(r.HandoffSHA256)) || r.PlanSHA256 != RestoreRecoveryPlanSHA256(p) || r.LocalHostUUID != p.Destination.HostUUID || restorePathsOverlap(r.Artifacts.Directory, p.Destination.ArchiveDirectory) || restorePathsOverlap(r.Artifacts.Directory, p.Destination.Root) {
		return restoreError("recovery input plan/local host/paths differ")
	}
	return validateRecoveryColdSource(b, r.SourceNativeJSON, r.Artifacts.CurrentMetadataSHA256)
}
func validateRecoveryColdSource(b RestoreBinding, nativeJSON json.RawMessage, metadata string) error {
	var n struct {
		Node       string            `json:"node_id"`
		Host       string            `json:"host_uuid"`
		VMID       string            `json:"vm_id"`
		UUID       string            `json:"uuid"`
		Name       string            `json:"name"`
		Version    int               `json:"version"`
		Protected  bool              `json:"data_protected"`
		State      string            `json:"state"`
		Persistent bool              `json:"persistent"`
		Auto       bool              `json:"autostart"`
		Once       bool              `json:"autostart_once"`
		CopyReady  bool              `json:"copy_ready"`
		XML        string            `json:"domain_xml"`
		Metadata   string            `json:"metadata_sha256"`
		Files      []json.RawMessage `json:"files"`
	}
	if len(nativeJSON) > 4<<20 || json.Unmarshal(nativeJSON, &n) != nil {
		return restoreError("invalid recovery source snapshot")
	}
	if metadata == "" {
		metadata = n.Metadata
	}
	if !backupHash.MatchString(metadata) {
		return restoreError("recovery source metadata hash absent")
	}
	v := b.CurrentOwner.SourceVM
	if n.Node != v.NodeID || n.Host != b.CurrentOwner.HostUUID || n.VMID != v.VmID || n.UUID != v.LibvirtUUID || n.Name != v.LibvirtName || n.Version != v.Version || !n.Protected || n.State != "shutoff" || !n.Persistent || n.Auto || n.Once || n.CopyReady || len(n.Files) == 0 || n.Metadata != metadata {
		return restoreError("recovery source is not the current cold protected owner")
	}
	var ident struct {
		Name string `xml:"name"`
		UUID string `xml:"uuid"`
	}
	if xml.Unmarshal([]byte(n.XML), &ident) != nil || ident.Name != v.LibvirtName || ident.UUID != v.LibvirtUUID {
		return restoreError("recovery source XML identity changed")
	}
	_, err := canonicalRestoreXML(n.XML)
	return err
}

func (s *Store) recoveryInputsLocked(id string) (RestoreRecoveryInputs, error) {
	var r RestoreRecoveryInputs
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreRecoveryInputsEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	p, err := s.restoreRecoveryPlanLocked(id)
	if err != nil {
		return r, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return r, err
	}
	if err = r.Validate(p, b); err != nil {
		return r, err
	}
	return r, s.checkRecoverySourceModeLocked(id, r.HandoffSHA256, r.SourceNativeJSON)
}
func (s *Store) RecoveryInputs(id string) (RestoreRecoveryInputs, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryInputsLocked(id)
}
func (s *Store) PrepareRecoveryInputs(id string, p RestoreRecoveryPlan, r RestoreRecoveryInputs) error {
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
	if err = r.Validate(p, b); err != nil {
		return err
	}
	if err = s.checkRecoverySourceModeLocked(id, r.HandoffSHA256, r.SourceNativeJSON); err != nil {
		return err
	}
	prior, err := s.recoveryInputsLocked(id)
	if err == nil {
		if !backupSame(prior, r) {
			return restoreError("recovery inputs cannot be replaced")
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	raw, _ := json.Marshal(r)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RestoreRecoveryInputsEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	done = true
	return nil
}
