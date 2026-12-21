package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

const RestoreTargetEvent = "restore_target_staged"

type RestoreTargetFile struct {
	WorkPath    string `json:"work_path"`
	SourcePath  string `json:"source_path"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Format      string `json:"format"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	VirtualSize int64  `json:"virtual_size"`
	BackingName string `json:"backing_name,omitempty"`
}

// A sealed local candidate. It proves neither remote readiness nor definition,
// ownership, guest boot or independent DR. Current owner/fence are unchanged.
type RestoreTargetReceipt struct {
	Schema            int                 `json:"schema"`
	OperationID       string              `json:"operation_id"`
	Namespace         string              `json:"namespace"`
	ArtifactsSHA256   string              `json:"artifacts_sha256"`
	NodeID            string              `json:"node_id"`
	HostUUID          string              `json:"host_uuid"`
	Pool              string              `json:"pool"`
	Root              string              `json:"root"`
	Directory         string              `json:"directory"`
	CapturedDomainXML string              `json:"captured_domain_xml"`
	DomainXML         string              `json:"domain_xml"`
	DomainSHA256      string              `json:"domain_sha256"`
	Files             []RestoreTargetFile `json:"files"`
}

func RestoreArtifactsSHA256(r RestoreArtifactReceipt) string {
	raw, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func RestoreTargetFilesSHA256(r RestoreTargetReceipt) string {
	raw, _ := json.Marshal(r.Files)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func restorePathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
func (r RestoreTargetReceipt) Validate(id string, b RestoreBinding, a RestoreArtifactReceipt) error {
	return r.validateLocation(id, b, a, b.CurrentOwner.SourceVM.NodeID, b.CurrentOwner.HostUUID)
}
func (r RestoreTargetReceipt) ValidateRecovery(id string, p RestoreRecoveryPlan, b RestoreBinding, a RestoreArtifactReceipt) error {
	if err := p.Validate(id, b); err != nil {
		return err
	}
	if r.Pool != p.Destination.Pool || r.Root != p.Destination.Root {
		return restoreError("recovery target storage differs from immutable destination")
	}
	if restorePathsOverlap(r.Directory, p.Destination.ArchiveDirectory) {
		return restoreError("recovery candidate overlaps copied archive")
	}
	return r.validateLocation(id, b, a, p.Destination.NodeID, p.Destination.HostUUID)
}
func (r RestoreTargetReceipt) validateLocation(id string, b RestoreBinding, a RestoreArtifactReceipt, nodeID, hostUUID string) error {

	if err := a.Validate(b); err != nil {
		return err
	}
	m := MigrationTransferManifest{Namespace: r.Namespace}
	if _, err := m.NamespaceKey(id); err != nil || r.Namespace == "" {
		return restoreError("restore target namespace invalid")
	}
	if r.Schema != 1 || r.OperationID != id || r.ArtifactsSHA256 != RestoreArtifactsSHA256(a) || r.NodeID != nodeID || r.HostUUID != hostUUID || !migrationComponent.MatchString(r.Pool) || !filepath.IsAbs(r.Root) || filepath.Clean(r.Root) != r.Root || r.Root == "/" || !filepath.IsAbs(r.Directory) || filepath.Clean(r.Directory) != r.Directory || !strings.HasPrefix(filepath.Base(r.Directory), r.Namespace+"-") || len(r.DomainXML) > 4<<20 || r.DomainXML == "" || fmt.Sprintf("%x", sha256.Sum256([]byte(r.DomainXML))) != r.DomainSHA256 {
		return restoreError("restore target is incomplete or misbound")
	}
	for _, root := range []string{a.Directory, b.Archive.Target.Root} {
		if restorePathsOverlap(r.Directory, root) {
			return restoreError("restore target staging overlaps protected directories")
		}
	}
	work := map[string]RestoreArtifactFile{}
	domainHash := ""
	for _, f := range a.Files {
		if f.Role == "domain_xml" {
			domainHash = f.SHA256
		}
		if f.Role != "domain_xml" && f.Role != "network_xml" {
			work[f.WorkPath] = f
		}
	}
	if domainHash == "" || fmt.Sprintf("%x", sha256.Sum256([]byte(r.CapturedDomainXML))) != domainHash || len(r.Files) != len(work) {
		return restoreError("restore target captured XML or file closure differs")
	}
	names := map[string]string{}
	sources := map[string]bool{}
	seen := map[string]bool{}
	for _, f := range r.Files {
		w, ok := work[f.WorkPath]
		name, err := MigrationDestinationObject(b.CurrentOwner.SourceVM.VmID, r.Namespace, f.WorkPath)
		if !ok || err != nil || name != f.Name || seen[f.WorkPath] || !filepath.IsAbs(f.SourcePath) || filepath.Clean(f.SourcePath) != f.SourcePath || sources[f.SourcePath] || f.Role != w.Role || f.Format != w.Format || f.VirtualSize != w.VirtualSize || f.Bytes <= 0 || !backupHash.MatchString(f.SHA256) {
			return restoreError("restore target file mapping invalid")
		}
		seen[f.WorkPath] = true
		sources[f.SourcePath] = true
		names[f.WorkPath] = f.Name
		if w.Format == "raw" && (f.Bytes != w.Bytes || f.SHA256 != w.SHA256) {
			return restoreError("raw restore target bytes changed")
		}
	}
	for _, f := range r.Files {
		if sources[filepath.Join(r.Root, f.Name)] {
			return restoreError("restore target aliases captured source")
		}
		if f.BackingName != names[work[f.WorkPath].BackingWorkPath] {
			return restoreError("restore target backing graph differs")
		}
	}
	return nil
}
func (s *Store) restoreTargetLocked(id string) (RestoreTargetReceipt, error) {
	var r RestoreTargetReceipt
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreTargetEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return r, err
	}
	a, err := s.restoreArtifactsLocked(id)
	if err != nil {
		return r, err
	}
	return r, r.Validate(id, b, a)
}
func (s *Store) RestoreTarget(id string) (RestoreTargetReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreTargetLocked(id)
}
func (s *Store) PrepareRestoreTarget(id string, b RestoreBinding, r RestoreTargetReceipt) error {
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
	if err := s.checkRestoreClaimLocked(id, b, "running"); err != nil {
		return err
	}
	a, err := s.restoreArtifactsLocked(id)
	if err != nil {
		return err
	}
	if err = r.Validate(id, b, a); err != nil {
		return err
	}
	prior, err := s.restoreTargetLocked(id)
	if err == nil {
		if !backupSame(prior, r) {
			return restoreError("restore target cannot be replaced")
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	raw, _ := json.Marshal(r)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RestoreTargetEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	done = true
	return nil
}
