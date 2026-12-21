package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
)

const RestoreResolving = "restore_resolving"
const RestoreResolutionIntentEvent = "restore_resolution_intent"
const RestoreResolutionEvent = "restore_resolution_committed"
const RestoreComplete = "complete"
const RestoreAbort = "abort"

type RestoreResolutionProof struct {
	Schema                    int             `json:"schema"`
	Mode                      string          `json:"mode"`
	TargetSHA256              string          `json:"target_sha256,omitempty"`
	IntentSHA256              string          `json:"intent_sha256,omitempty"`
	DomainXML                 string          `json:"domain_xml"`
	MetadataSHA256            string          `json:"metadata_sha256"`
	NativeJSON                json.RawMessage `json:"native_json"`
	OriginalResourcesVerified bool            `json:"original_resources_verified"`
	TargetBytesVerified       bool            `json:"target_bytes_verified"`
}
type RestoreResolutionReceipt struct {
	Schema      int                    `json:"schema"`
	OperationID string                 `json:"operation_id"`
	Mode        string                 `json:"mode"`
	OriginalVM  domain.VmRecord        `json:"original_vm"`
	ResultVM    domain.VmRecord        `json:"result_vm"`
	Proof       RestoreResolutionProof `json:"proof"`
}

func (s *Store) restoreResolutionModeLocked(id string) (string, error) {
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreResolutionIntentEvent).Scan(&raw); err != nil {
		return "", err
	}
	var x struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal([]byte(raw), &x); err != nil {
		return "", err
	}
	if x.Mode != RestoreComplete && x.Mode != RestoreAbort {
		return "", restoreError("invalid restore resolution direction")
	}
	return x.Mode, nil
}
func (s *Store) RestoreResolutionMode(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreResolutionModeLocked(id)
}
func (s *Store) restoreResolutionLocked(id string) (RestoreResolutionReceipt, error) {
	var r RestoreResolutionReceipt
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreResolutionEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	if r.Schema != 1 || r.OperationID != id || r.OriginalVM.VmID != r.ResultVM.VmID || (r.Mode != RestoreComplete && r.Mode != RestoreAbort) {
		return r, restoreError("restore terminal receipt invalid")
	}
	op, err := s.getOperationLocked(id)
	if err != nil {
		return r, err
	}
	expected, stage := domain.OpSucceeded, "restore_committed"
	if r.Mode == RestoreAbort {
		expected, stage = domain.OpResolved, "restore_aborted"
	}
	if op.OpType != domain.OpColdRestore || op.VmID != r.OriginalVM.VmID || op.Status != expected || op.Stage != stage {
		return r, restoreError("restore terminal operation/receipt differs")
	}
	if (r.Mode == RestoreComplete && r.ResultVM.Version != r.OriginalVM.Version+1) || (r.Mode == RestoreAbort && !reflect.DeepEqual(r.ResultVM, r.OriginalVM)) {
		return r, restoreError("restore terminal resource/version receipt invalid")
	}
	return r, nil
}
func (s *Store) RestoreResolution(id string) (RestoreResolutionReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreResolutionLocked(id)
}

// One durable direction wins before any physical resolution. Preparation APIs
// reject the new stage; unknown outcomes may only resume that same direction.
func (s *Store) BeginRestoreResolution(id string, b RestoreBinding, mode string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if mode != RestoreComplete && mode != RestoreAbort {
		return op, restoreError("invalid restore resolution mode")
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
	if prior, err := s.restoreResolutionLocked(id); err == nil {
		if prior.Mode != mode {
			return op, restoreError("restore already resolved in another direction")
		}
		return op, nil
	} else if err != sql.ErrNoRows {
		return op, err
	}
	if op.Stage != RestoreSourceClaimed && op.Stage != RestoreResolving {
		return op, restoreError("restore stage not resolvable")
	}
	if err = s.checkRestoreOwnerLocked(id, b, domain.OpBlocked, op.Stage); err != nil {
		return op, err
	}
	prior, err := s.restoreResolutionModeLocked(id)
	if err == nil {
		if prior != mode {
			return op, restoreError("restore resolution direction is immutable")
		}
	} else if err != sql.ErrNoRows {
		return op, err
	} else {
		if op.Stage != RestoreSourceClaimed {
			return op, restoreError("resolution stage lacks intent")
		}
		if mode == RestoreComplete {
			target, err := s.restoreTargetLocked(id)
			if err != nil {
				return op, err
			}
			def, err := s.restoreDefinitionLocked(id)
			if err != nil {
				return op, err
			}
			if _, err = BuildRestoredVM(b, target, def); err != nil {
				return op, err
			}
		}
		raw, _ := json.Marshal(struct {
			Mode string `json:"mode"`
		}{mode})
		if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RestoreResolutionIntentEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
			return op, err
		}
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=NULL,error_message=NULL,updated_at=? WHERE operation_id=?`, string(domain.OpRunning), RestoreResolving, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return op, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, err
	}
	done = true
	return s.getOperationLocked(id)
}
func (s *Store) CheckRestoreResolutionClaim(id string, b RestoreBinding, mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	if err := s.checkRestoreOwnerLocked(id, b, domain.OpRunning, RestoreResolving); err != nil {
		return err
	}
	actual, err := s.restoreResolutionModeLocked(id)
	if err != nil {
		return err
	}
	if actual != mode {
		return restoreError("restore resolution direction changed")
	}
	return nil
}
func (p RestoreResolutionProof) Validate(b RestoreBinding, target *RestoreTargetReceipt, intent *RestoreDefinitionIntent) error {
	if err := b.Validate(); err != nil {
		return err
	}
	v := b.CurrentOwner.SourceVM
	var n struct {
		Node       string `json:"node_id"`
		Host       string `json:"host_uuid"`
		VMID       string `json:"vm_id"`
		UUID       string `json:"uuid"`
		Name       string `json:"name"`
		Version    int    `json:"version"`
		State      string `json:"state"`
		Persistent bool   `json:"persistent"`
		Auto       bool   `json:"autostart"`
		Once       bool   `json:"autostart_once"`
		Protected  bool   `json:"data_protected"`
		XML        string `json:"domain_xml"`
		Meta       string `json:"metadata_sha256"`
	}
	if len(p.NativeJSON) > 4<<20 || json.Unmarshal(p.NativeJSON, &n) != nil {
		return restoreError("invalid native resolution proof")
	}
	if p.Schema != 1 || (p.Mode != RestoreComplete && p.Mode != RestoreAbort) || n.Node != v.NodeID || n.Host != b.CurrentOwner.HostUUID || n.VMID != v.VmID || n.UUID != v.LibvirtUUID || n.Name != v.LibvirtName || n.Version != v.Version || n.State != "shutoff" || !n.Persistent || n.Auto || n.Once || !n.Protected || n.XML != p.DomainXML || n.Meta != p.MetadataSHA256 || !backupHash.MatchString(p.MetadataSHA256) || !p.OriginalResourcesVerified {
		return restoreError("resolution requires fresh original-resource/cold-owner proof")
	}
	var identity struct {
		Name string `xml:"name"`
		UUID string `xml:"uuid"`
	}
	if xml.Unmarshal([]byte(p.DomainXML), &identity) != nil || identity.Name != v.LibvirtName || identity.UUID != v.LibvirtUUID {
		return restoreError("resolution XML identity differs")
	}
	if target != nil {
		if p.TargetSHA256 != RestoreTargetSHA256(*target) {
			return restoreError("resolution target changed")
		}
	} else if p.TargetSHA256 != "" {
		return restoreError("resolution has unselected target")
	}
	if intent != nil {
		if p.IntentSHA256 != RestoreDefinitionIntentSHA256(*intent) {
			return restoreError("resolution original snapshot changed")
		}
	} else if p.IntentSHA256 != "" {
		return restoreError("resolution has unselected snapshot")
	}
	if p.Mode == RestoreComplete {
		if target == nil || intent == nil || !p.TargetBytesVerified {
			return restoreError("completion lacks target proof")
		}
		return CompareRestoreDefinitionXML(target.DomainXML, p.DomainXML)
	}
	if intent != nil {
		if p.MetadataSHA256 != intent.MetadataSHA256 {
			return restoreError("original metadata not restored")
		}
		return CompareRestoreDefinitionXML(intent.DomainXML, p.DomainXML)
	}
	return VerifyRestoreOriginalInventory(b, p.DomainXML)
}

// Before any definition intent the protocol cannot have changed the domain.
// Require the original full imported XML fingerprint; missing/stale data refuses.
func VerifyRestoreOriginalInventory(b RestoreBinding, xmlText string) error {
	var inv importvm.Preview
	if json.Unmarshal(b.CurrentOwner.SourceVM.ImportedInventory, &inv) != nil || inv.NodeID != b.CurrentOwner.SourceVM.NodeID || inv.UUID != b.CurrentOwner.SourceVM.LibvirtUUID || !backupHash.MatchString(inv.XMLSHA256) || fmt.Sprintf("%x", sha256.Sum256([]byte(xmlText))) != inv.XMLSHA256 {
		return restoreError("original imported XML fingerprint missing or changed")
	}
	return nil
}
func (s *Store) CommitRestoreResolution(id string, b RestoreBinding, p RestoreResolutionProof) (RestoreResolutionReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out RestoreResolutionReceipt
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return out, err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	sealed, err := s.restoreBindingLocked(id)
	if err != nil {
		return out, err
	}
	if !backupSame(sealed, b) {
		return out, restoreError("resolution binding changed")
	}
	if prior, err := s.restoreResolutionLocked(id); err == nil {
		if prior.Mode != p.Mode {
			return out, restoreError("terminal restore direction differs")
		}
		return prior, nil
	} else if err != sql.ErrNoRows {
		return out, err
	}
	if err = s.checkRestoreOwnerLocked(id, b, domain.OpRunning, RestoreResolving); err != nil {
		return out, err
	}
	mode, err := s.restoreResolutionModeLocked(id)
	if err != nil {
		return out, err
	}
	if mode != p.Mode {
		return out, restoreError("resolution proof direction differs")
	}
	var target *RestoreTargetReceipt
	if r, e := s.restoreTargetLocked(id); e == nil {
		target = &r
	} else if e != sql.ErrNoRows {
		return out, e
	}
	var intent *RestoreDefinitionIntent
	if i, e := s.restoreDefinitionIntentLocked(id); e == nil {
		intent = &i
	} else if e != sql.ErrNoRows {
		return out, e
	}
	if err = p.Validate(b, target, intent); err != nil {
		return out, err
	}
	current := b.CurrentOwner.SourceVM
	next := current
	status, stage := domain.OpResolved, "restore_aborted"
	if mode == RestoreComplete {
		def, e := s.restoreDefinitionLocked(id)
		if e != nil {
			return out, e
		}
		if err = CompareRestoreDefinitionXML(def.DomainXML, p.DomainXML); err != nil {
			return out, err
		}
		// Semantically equivalent SDK formatting may differ from the earlier
		// definition receipt. Inventory fingerprints must describe this fresh
		// completion observation, not an older serialization of the same XML.
		def.DomainXML = p.DomainXML
		def.DomainSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(p.DomainXML)))
		next, err = BuildRestoredVM(b, *target, def)
		if err != nil {
			return out, err
		}
		status, stage = domain.OpSucceeded, "restore_committed"
		if err = s.putVMTx(next); err != nil {
			return out, err
		}
	}
	res, err := s.db.Exec(`UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=? AND version=?`, current.VmID, id, next.Version)
	if err != nil {
		return out, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return out, restoreError("resolution fence/version changed")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=?,error_code=NULL,error_message=NULL WHERE operation_id=?`, string(status), stage, now, id); err != nil {
		return out, err
	}
	out = RestoreResolutionReceipt{Schema: 1, OperationID: id, Mode: mode, OriginalVM: current, ResultVM: next, Proof: p}
	raw, _ := json.Marshal(out)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RestoreResolutionEvent, string(raw), now); err != nil {
		return out, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return out, err
	}
	done = true
	return out, nil
}

// Pure snapshot transformation; never uses current host stat as restored bytes.
func BuildRestoredVM(b RestoreBinding, r RestoreTargetReceipt, def RestoreDefinitionReceipt) (domain.VmRecord, error) {
	return buildRestoredVMAtNode(b, r, def, b.CurrentOwner.SourceVM.NodeID)
}
func buildRestoredVMAtNode(b RestoreBinding, r RestoreTargetReceipt, def RestoreDefinitionReceipt, node string) (domain.VmRecord, error) {
	var next domain.VmRecord
	if err := b.Validate(); err != nil {
		return next, err
	}
	current, captured := b.CurrentOwner.SourceVM, b.CapturedSource.SourceVM
	raw, _ := json.Marshal(current)
	if err := json.Unmarshal(raw, &next); err != nil {
		return next, err
	}
	same := captured
	same.NodeID = current.NodeID
	same.ImportedInventory = current.ImportedInventory
	same.RetainedImportInventories = current.RetainedImportInventories
	same.Volumes = current.Volumes
	same.Version = current.Version
	same.MemoryMB = current.MemoryMB
	same.VCPUs = current.VCPUs
	same.DiskGB = current.DiskGB
	if !reflect.DeepEqual(same, current) {
		return next, restoreError("restored identity/network/generation changes unsupported")
	}
	var currentInventory importvm.Preview
	if json.Unmarshal(current.ImportedInventory, &currentInventory) != nil {
		return next, restoreError("current imported inventory missing")
	}
	var inv importvm.Preview
	if json.Unmarshal(captured.ImportedInventory, &inv) != nil || inv.NodeID != captured.NodeID || inv.UUID != captured.LibvirtUUID || len(inv.Files) == 0 {
		return next, restoreError("captured full inventory missing")
	}
	if !reflect.DeepEqual(inv.NICs, currentInventory.NICs) {
		return next, restoreError("restoring changed NIC identity unsupported")
	}
	paths := map[string]string{}
	files := map[string]RestoreTargetFile{}
	for _, f := range r.Files {
		if paths[f.SourcePath] != "" {
			return next, restoreError("duplicate restored source path")
		}
		paths[f.SourcePath] = filepath.Join(r.Root, f.Name)
		files[f.SourcePath] = f
	}
	seen := map[string]bool{}
	for j := range inv.Files {
		f := &inv.Files[j]
		if path := paths[f.Path]; path != "" {
			seen[f.Path] = true
			f.Size = files[f.Path].Bytes
			f.Path = path
		} else if f.Role != "firmware_loader" && f.Role != "firmware_template" && f.Role != "host_emulator" {
			return next, restoreError("captured file outside restored target")
		}
		f.Identity = ""
		f.ModifiedNS = 0
	}
	if len(seen) != len(paths) {
		return next, restoreError("restored target missing captured resource")
	}
	for j := range inv.Disks {
		for k := range inv.Disks[j].Chain {
			f := &inv.Disks[j].Chain[k]
			old := f.Filename
			if paths[old] == "" {
				return next, restoreError("restored chain outside target")
			}
			f.Filename = paths[old]
			if f.BackingFilename != "" {
				if k+1 >= len(inv.Disks[j].Chain) || paths[inv.Disks[j].Chain[k+1].Filename] == "" {
					return next, restoreError("restored backing outside target")
				}
				f.BackingFilename = filepath.Base(paths[inv.Disks[j].Chain[k+1].Filename])
			}
		}
	}
	if captured.Volumes != nil {
		next.Volumes = append([]domain.Volume{}, captured.Volumes...)
	}
	for j := range next.Volumes {
		if path := paths[next.Volumes[j].Path]; path != "" {
			next.Volumes[j].Path = path
		}
	}
	if len(next.Volumes) != len(inv.Files) {
		return next, restoreError("restored volumes/inventory mismatch")
	}
	next.Version = current.Version + 1
	next.MemoryMB = captured.MemoryMB
	next.VCPUs = captured.VCPUs
	next.DiskGB = captured.DiskGB
	inv.NodeID = node
	next.NodeID = node
	inv.SchemaVersion = 2
	inv.MetadataOrigin = "restore_verified_bytes_no_remote_stat"
	inv.State = "shutoff"
	inv.Fingerprint = ""
	inv.XMLSHA256 = def.DomainSHA256
	inv.CommitReady = false
	inv.ExistingVMID = current.VmID
	inv.ExistingVersion = &next.Version
	var err error
	next.ImportedInventory, err = json.Marshal(inv)
	if err != nil {
		return next, err
	}
	next.RetainedImportInventories = append(append([]json.RawMessage{}, current.RetainedImportInventories...), append(json.RawMessage(nil), current.ImportedInventory...))
	return next, nil
}
