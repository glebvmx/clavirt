package store

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const RestoreArtifactsEvent = "restore_artifacts_verified"

type RestoreArtifactFile struct {
	ArchivePath     string `json:"archive_path"`
	WorkPath        string `json:"work_path"`
	Role            string `json:"role"`
	Format          string `json:"format,omitempty"`
	Bytes           int64  `json:"bytes"`
	SHA256          string `json:"sha256"`
	VirtualSize     int64  `json:"virtual_size,omitempty"`
	BackingWorkPath string `json:"backing_work_path,omitempty"`
}

// Server-verified metadata, never a staff proof or permission to define/start.
type RestoreArtifactReceipt struct {
	Schema                int                   `json:"schema"`
	BackupOperationID     string                `json:"backup_operation_id"`
	Archive               BackupReceipt         `json:"archive"`
	Directory             string                `json:"directory"`
	WorkReceiptSHA256     string                `json:"work_receipt_sha256"`
	CurrentMetadataSHA256 string                `json:"current_metadata_sha256"`
	Files                 []RestoreArtifactFile `json:"files"`
}

func (r RestoreArtifactReceipt) Validate(b RestoreBinding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	if r.Schema != 1 || r.BackupOperationID != b.BackupOperationID || !backupSame(r.Archive, b.Archive) || !filepath.IsAbs(r.Directory) || filepath.Clean(r.Directory) != r.Directory || r.Directory == "/" || !backupHash.MatchString(r.WorkReceiptSHA256) || !backupHash.MatchString(r.CurrentMetadataSHA256) || len(r.Files) != b.Archive.ObjectCount || len(r.Files) > 256 {
		return restoreError("restore artifact receipt is incomplete or misbound")
	}
	if r.Directory == b.Archive.Target.Root || strings.HasPrefix(r.Directory, b.Archive.Target.Root+"/") || strings.HasPrefix(b.Archive.Target.Root, r.Directory+"/") {
		return restoreError("restore/archive directories overlap")
	}
	archive, work := map[string]bool{}, map[string]RestoreArtifactFile{}
	roots, disks := 0, 0
	for _, f := range r.Files {
		if !backupGeneration.MatchString(f.ArchivePath) || !backupGeneration.MatchString(f.WorkPath) || f.ArchivePath == "." || f.ArchivePath == ".." || f.WorkPath == "." || f.WorkPath == ".." || archive[f.ArchivePath] || work[f.WorkPath].WorkPath != "" || f.Bytes <= 0 || !backupHash.MatchString(f.SHA256) {
			return restoreError("invalid restore artifact file")
		}
		switch f.Role {
		case "domain_xml", "network_xml":
			if f.Format != "" || f.VirtualSize != 0 || f.BackingWorkPath != "" || f.Bytes > 4<<20 {
				return restoreError("invalid restore XML artifact")
			}
			if f.Role == "domain_xml" {
				roots++
			}
		case "disk", "data", "backing", "cdrom", "nvram":
			if f.Role == "disk" || f.Role == "data" {
				disks++
			}
			if (f.Format != "raw" && f.Format != "qcow2") || f.VirtualSize <= 0 || ((f.Role == "cdrom" || f.Role == "nvram") && f.Format != "raw") {
				return restoreError("invalid restore image artifact")
			}
		default:
			return restoreError("unknown restore artifact role")
		}
		archive[f.ArchivePath] = true
		work[f.WorkPath] = f
	}
	if roots != 1 || disks == 0 {
		return restoreError("restore requires one domain XML")
	}
	for _, f := range r.Files {
		seen := map[string]bool{f.WorkPath: true}
		for f.BackingWorkPath != "" {
			next, ok := work[f.BackingWorkPath]
			if !ok || next.Role != "backing" || f.Format != "qcow2" || seen[next.WorkPath] || len(seen) >= 16 {
				return restoreError("restore backing graph invalid")
			}
			seen[next.WorkPath] = true
			f = next
		}
	}
	return nil
}
func (s *Store) restoreArtifactsLocked(id string) (RestoreArtifactReceipt, error) {
	var r RestoreArtifactReceipt
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreArtifactsEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return r, err
	}
	return r, r.Validate(b)
}
func (s *Store) RestoreArtifacts(id string) (RestoreArtifactReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreArtifactsLocked(id)
}

// PrepareRestoreArtifacts records immutable proof while retaining source fence,
// status and resources. Caller must validate real bytes under a continuous lease.
func (s *Store) PrepareRestoreArtifacts(id string, b RestoreBinding, r RestoreArtifactReceipt) error {
	if err := r.Validate(b); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkRestoreClaimLocked(id, b, domain.OpRunning); err != nil {
		return err
	}
	prior, err := s.restoreArtifactsLocked(id)
	if err == nil {
		if !backupSame(prior, r) {
			return restoreError("restore artifact proof cannot be replaced")
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	raw, _ := json.Marshal(r)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, RestoreArtifactsEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	committed = true
	return nil
}

// Pause after verified preparation. NOT success or ownership promotion; source
// remains fenced until explicit safe completion or abort.
func (s *Store) PauseRestoreArtifacts(id string, b RestoreBinding) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	committed := false
	defer func() {
		if !committed {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkRestoreClaimLocked(id, b, domain.OpRunning); err != nil {
		return op, err
	}
	if _, err := s.restoreArtifactsLocked(id); err != nil {
		return op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	message := "restore preparation verified; explicit continuation required; source fence retained"
	if _, err := s.restoreDefinitionLocked(id); err == nil {
		message = "restore target defined cold; owner completion pending; source fence retained"
	} else if err != sql.ErrNoRows {
		return op, err
	}
	if _, err := s.db.Exec(`UPDATE operations SET status=?,error_code=?,error_message=?,updated_at=? WHERE operation_id=?`, string(domain.OpBlocked), string(domain.CodeUnknownState), message, now, id); err != nil {
		return op, err
	}
	if _, err := s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, "restore_artifacts_paused", `{}`, now); err != nil {
		return op, err
	}
	if err := s.backupCommitLocked(); err != nil {
		return op, err
	}
	committed = true
	return s.getOperationLocked(id)
}
