package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const MigrationOwnershipEvent = "migration_owner_committed"

func MigrationDestinationObject(vmID, namespace, rel string) (string, error) {
	if len(namespace) > 64 || !migrationComponent.MatchString(namespace) || !migrationComponent.MatchString(rel) || filepath.Base(rel) != rel {
		return "", fmt.Errorf("unsafe migration object component")
	}
	h := sha256.Sum256([]byte(vmID))
	return "clavirt-" + hex.EncodeToString(h[:])[:24] + "-" + namespace + "--" + rel, nil
}

type MigrationCommitProof struct {
	Namespace      string
	Definition     MigrationDefinitionReceipt
	SourceVerified bool
	DestinationOff bool // persistent, regular and one-shot autostart off
}
type MigrationOwnershipReceipt struct {
	Schema     int                        `json:"schema"`
	PlanSHA256 string                     `json:"plan_sha256"`
	Namespace  string                     `json:"namespace"`
	Definition MigrationDefinitionReceipt `json:"definition"`
	SourceVM   domain.VmRecord            `json:"source_vm"`
	DestVM     domain.VmRecord            `json:"dest_vm"`
}

func MigrationManifestSHA256(m MigrationTransferManifest) (string, error) {
	m.Files = append([]MigrationTransferredFile(nil), m.Files...)
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Rel < m.Files[j].Rel })
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}
func (s *Store) MigrationOwnership(opID string) (MigrationOwnershipReceipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.migrationOwnershipLocked(opID)
}
func (s *Store) migrationOwnershipLocked(opID string) (MigrationOwnershipReceipt, bool, error) {
	var r MigrationOwnershipReceipt
	var raw string
	err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, MigrationOwnershipEvent).Scan(&raw)
	if err == sql.ErrNoRows {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if err = json.Unmarshal([]byte(raw), &r); err != nil {
		return r, false, err
	}
	if r.Schema != 1 || r.SourceVM.VmID != r.DestVM.VmID || r.SourceVM.NodeID == r.DestVM.NodeID || r.DestVM.Version != r.SourceVM.Version+1 {
		return r, false, stagingError("invalid ownership receipt")
	}
	return r, true, nil
}

// Host observations happen before this transaction under the live source fence.
// Build must be pure (no Store/host I/O). Commit changes owner/resources/version,
// terminal operation, source retention and fence in one SQLite transaction.
func (s *Store) CommitMigrationOwnership(opID string, b MigrationBinding, proof MigrationCommitProof, build func(domain.VmRecord) (domain.VmRecord, error)) (MigrationOwnershipReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result MigrationOwnershipReceipt
	if err := b.Validate(); err != nil {
		return result, err
	}
	if build == nil || !proof.SourceVerified || !proof.DestinationOff || proof.Namespace == "" || proof.Definition.UUID != b.LibvirtUUID || proof.Definition.HostUUID != b.DestHostUUID || !migrationSHA(proof.Definition.DomainSHA256, 32) {
		return result, stagingError("migration ownership proof incomplete")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return result, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return result, err
	}
	actualBinding, err := s.migrationBindingLocked(opID)
	if err != nil {
		return result, err
	}
	actualJSON, _ := json.Marshal(actualBinding)
	wantJSON, _ := json.Marshal(b)
	if string(actualJSON) != string(wantJSON) {
		return result, stagingError("ownership binding differs from original intent")
	}
	prior, found, err := s.migrationOwnershipLocked(opID)
	if err != nil {
		return result, err
	}
	if found {
		if op.Status != domain.OpSucceeded || prior.PlanSHA256 != b.PlanSHA256 || prior.Namespace != proof.Namespace || prior.Definition != proof.Definition {
			return result, stagingError("migration owner replay differs from receipt")
		}
		return prior, nil
	}
	if err = s.checkMigrationPreparationLocked(opID, b); err != nil {
		return result, err
	}
	ready, found, err := s.migrationStagingLocked(opID, b)
	if err != nil {
		return result, err
	}
	if !found || ready.Manifest.Namespace != proof.Namespace {
		return result, stagingError("migration owner has no selected staging")
	}
	if abandoned, err := s.attemptAbandonedLocked(opID, proof.Namespace); err != nil {
		return result, err
	} else if abandoned {
		return result, stagingError("abandoned attempt cannot own destination")
	}
	verified, err := s.copyVerifiedLocked(opID, proof.Namespace)
	if err != nil {
		return result, err
	}
	if !verified {
		return result, stagingError("migration owner requires verified copy")
	}
	definition, found, err := s.migrationDefinitionLocked(opID)
	if err != nil {
		return result, err
	}
	manifestSHA, err := MigrationManifestSHA256(ready.Manifest)
	if err != nil {
		return result, err
	}
	if !found || definition != proof.Definition || definition.ManifestSHA256 != manifestSHA {
		return result, stagingError("migration owner definition differs from selected verified manifest")
	}
	source, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, b.VmID))
	if err != nil {
		return result, err
	}
	// Preserve a deep source snapshot even if a builder mutates shared slices.
	sourceRaw, err := json.Marshal(source)
	if err != nil {
		return result, err
	}
	next, err := build(source)
	if err != nil {
		return result, err
	}
	source = domain.VmRecord{}
	if err = json.Unmarshal(sourceRaw, &source); err != nil {
		return result, err
	}
	if next.NodeID != b.DestNode || len(next.ImportedInventory) == 0 || !json.Valid(next.ImportedInventory) || len(next.Volumes) != len(source.Volumes) {
		return result, stagingError("migration destination resource record invalid")
	}
	var inventory struct {
		Schema int    `json:"schema_version"`
		Origin string `json:"metadata_origin"`
		Node   string `json:"node_id"`
		UUID   string `json:"libvirt_uuid"`
		XMLSHA string `json:"xml_sha256"`
		Files  []struct {
			Path string `json:"path"`
		} `json:"files"`
	}
	if err = json.Unmarshal(next.ImportedInventory, &inventory); err != nil {
		return result, err
	}
	if inventory.Schema != 2 || inventory.Origin != "migration_verified_bytes_no_remote_stat" || inventory.Node != b.DestNode || inventory.UUID != b.LibvirtUUID || inventory.XMLSHA != definition.DomainSHA256 || len(inventory.Files) != len(next.Volumes) {
		return result, stagingError("destination logical inventory identity or resource set invalid")
	}
	filePaths := map[string]bool{}
	for _, f := range inventory.Files {
		if filePaths[f.Path] {
			return result, stagingError("duplicate destination inventory path")
		}
		filePaths[f.Path] = true
	}
	for _, v := range next.Volumes {
		if !filePaths[v.Path] {
			return result, stagingError("destination inventory does not match volumes")
		}
	}
	// Only paths and location-specific inventory may change. Identity, DATA
	// protection, lifecycle/IP/generation and all volume ownership stay intact.
	want := source
	want.NodeID = next.NodeID
	want.ImportedInventory = next.ImportedInventory
	var plan struct {
		Files []struct{ SourceAbs, DestRel string }
	}
	if err = json.Unmarshal(b.Plan, &plan); err != nil {
		return result, err
	}
	paths := map[string]string{}
	for _, f := range plan.Files {
		if !filepath.IsAbs(f.SourceAbs) || filepath.Clean(f.SourceAbs) != f.SourceAbs || paths[f.SourceAbs] != "" || !migrationComponent.MatchString(f.DestRel) {
			return result, stagingError("ambiguous owner resource mapping")
		}
		name, err := MigrationDestinationObject(b.VmID, proof.Namespace, f.DestRel)
		if err != nil {
			return result, err
		}
		paths[f.SourceAbs] = filepath.Join(b.DestRoot, name)
	}
	if source.Volumes != nil {
		want.Volumes = append(make([]domain.Volume, 0, len(source.Volumes)), source.Volumes...)
	}
	for i := range want.Volumes {
		if path := paths[want.Volumes[i].Path]; path != "" {
			want.Volumes[i].Path = path
		}
	}
	if !reflect.DeepEqual(want, next) {
		return result, stagingError("migration builder changed protected VM fields or resource paths")
	}
	next.Version = b.ExpectedVersion + 1
	next.RetainedImportInventories = append(append([]json.RawMessage(nil), source.RetainedImportInventories...), append(json.RawMessage(nil), source.ImportedInventory...))
	if err = s.putVMTx(next); err != nil {
		return result, err
	}
	res, err := s.db.Exec(`UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=? AND version=?`, b.VmID, opID, next.Version)
	if err != nil {
		return result, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return result, stagingError("migration source fence changed at commit")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=?,error_code=NULL,error_message=NULL WHERE operation_id=?`, string(domain.OpSucceeded), "migration_committed", now, opID); err != nil {
		return result, err
	}
	result = MigrationOwnershipReceipt{Schema: 1, PlanSHA256: b.PlanSHA256, Namespace: proof.Namespace, Definition: definition, SourceVM: source, DestVM: next}
	raw, err := json.Marshal(result)
	if err != nil {
		return result, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, MigrationOwnershipEvent, string(raw), now); err != nil {
		return result, err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		return result, err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return result, err
	}
	committed = true
	return result, nil
}
