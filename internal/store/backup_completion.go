package store

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const BackupTargetEvent = "backup_target_binding"
const BackupPreparedReceiptEvent = "backup_receipt_prepared"
const BackupCompletedEvent = "backup_completed"
const BackupCompleted = "backup_completed"

type BackupTarget struct {
	Schema   int    `json:"schema"`
	NodeID   string `json:"node_id"`
	HostUUID string `json:"host_uuid"`
	Root     string `json:"root"`
}

func (t BackupTarget) Validate() error {
	if t.Schema != 1 || t.NodeID == "" || strings.TrimSpace(t.NodeID) != t.NodeID || !backupUUID.MatchString(t.HostUUID) || t.HostUUID == "00000000-0000-0000-0000-000000000000" || !filepath.IsAbs(t.Root) || filepath.Clean(t.Root) != t.Root || t.Root == "/" {
		return &policy.Error{Code: domain.CodeOwnership, Message: "invalid immutable backup target"}
	}
	return nil
}

// BackupReceipt records a trusted collector's proof. Store validates journal
// consistency, not physical bytes/fsync/QEMU. It is not a staff request DTO.
type BackupReceipt struct {
	Schema         int          `json:"schema"`
	VMID           string       `json:"vm_id"`
	SourceNode     string       `json:"source_node"`
	SourceHostUUID string       `json:"source_host_uuid"`
	SourceVersion  int          `json:"source_version"`
	Target         BackupTarget `json:"target"`
	Generation     string       `json:"generation"`
	ManifestSchema string       `json:"manifest_schema"`
	ManifestSHA256 string       `json:"manifest_sha256"`
	MetadataSHA256 string       `json:"metadata_sha256"`
	ObjectCount    int          `json:"object_count"`
	TotalBytes     int64        `json:"total_bytes"`
}

var backupHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var backupGeneration = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

func (r BackupReceipt) validate(opID string, b BackupBinding) error {
	if err := r.Target.Validate(); err != nil {
		return err
	}
	if r.Schema != 1 || r.VMID != b.SourceVM.VmID || r.SourceNode != b.SourceVM.NodeID || r.SourceHostUUID != b.HostUUID || r.SourceVersion != b.SourceVM.Version || r.ManifestSchema != "clavirt-imported-vm-backup-v1" || !backupHash.MatchString(r.ManifestSHA256) || !backupHash.MatchString(r.MetadataSHA256) || r.ObjectCount < 2 || r.TotalBytes <= 0 || !backupGeneration.MatchString(r.Generation) || !strings.HasPrefix(r.Generation, opID+"-") || len(r.Generation) <= len(opID)+1 || len(r.Generation) > 255 {
		return &policy.Error{Code: domain.CodeOwnership, Message: "backup receipt differs from source/namespace or lacks complete proof metadata"}
	}
	return nil
}
func backupSame(a, b any) bool {
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e1 == nil && e2 == nil && string(x) == string(y)
}
func (s *Store) backupTargetLocked(opID string) (BackupTarget, error) {
	var t BackupTarget
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, BackupTargetEvent).Scan(&raw); err != nil {
		return t, err
	}
	if err := json.Unmarshal([]byte(raw), &t); err != nil {
		return t, err
	}
	return t, t.Validate()
}
func (s *Store) BackupTarget(opID string) (BackupTarget, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backupTargetLocked(opID)
}
func (s *Store) backupReceiptLocked(opID string) (BackupReceipt, error) {
	var r BackupReceipt
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, BackupPreparedReceiptEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	b, err := s.backupBindingLocked(opID)
	if err != nil {
		return r, err
	}
	return r, r.validate(opID, b)
}
func (s *Store) BackupReceipt(opID string) (BackupReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backupReceiptLocked(opID)
}

// BindColdBackupTarget seals server configuration before any archive effects.
// It performs no path I/O and cannot attest to mount/capacity/permissions.
func (s *Store) BindColdBackupTarget(opID string, b BackupBinding, target BackupTarget) error {
	if err := target.Validate(); err != nil {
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
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkBackupClaimLocked(opID, b); err != nil {
		return err
	}
	prior, err := s.backupTargetLocked(opID)
	if err == nil {
		if !backupSame(prior, target) {
			return &policy.Error{Code: domain.CodeOwnership, Message: "backup target cannot be retargeted"}
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	raw, _ := json.Marshal(target)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, opID, BackupTargetEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	committed = true
	return nil
}

// PrepareColdBackupReceipt persists a server-validated immutable artifact proof
// before terminal commit, so a commit failure cannot require blindly recopying.
func (s *Store) PrepareColdBackupReceipt(opID string, b BackupBinding, r BackupReceipt) error {
	if err := r.validate(opID, b); err != nil {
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
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkBackupClaimLocked(opID, b); err != nil {
		return err
	}
	target, err := s.backupTargetLocked(opID)
	if err != nil {
		return err
	}
	if !backupSame(target, r.Target) {
		return &policy.Error{Code: domain.CodeOwnership, Message: "backup receipt target differs from sealed target"}
	}
	prior, err := s.backupReceiptLocked(opID)
	if err == nil {
		if !backupSame(prior, r) {
			return &policy.Error{Code: domain.CodeOwnership, Message: "backup prepared receipt cannot be overwritten"}
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	raw, _ := json.Marshal(r)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, opID, BackupPreparedReceiptEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	committed = true
	return nil
}

// CommitColdBackup records terminal success/receipt audit and releases only this
// claim atomically. Caller must revalidate source/artifacts under a live lease;
// journal metadata alone is not a backup or permission to promote a VM.
func (s *Store) CommitColdBackup(opID string, b BackupBinding) (BackupReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var receipt BackupReceipt
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return receipt, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return receipt, err
	}
	sealed, err := s.backupBindingLocked(opID)
	if err != nil {
		return receipt, err
	}
	if !backupSame(sealed, b) || op.OpType != domain.OpBackup || op.VmID != b.SourceVM.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != b.SourceVM.Version {
		return receipt, &policy.Error{Code: domain.CodeOwnership, Message: "backup commit source binding/intent differs"}
	}
	receipt, err = s.backupReceiptLocked(opID)
	if err != nil {
		return receipt, err
	}
	target, err := s.backupTargetLocked(opID)
	if err != nil {
		return receipt, err
	}
	if !backupSame(target, receipt.Target) {
		return receipt, &policy.Error{Code: domain.CodeOwnership, Message: "backup receipt target differs"}
	}
	if op.Status == domain.OpSucceeded && op.Stage == BackupCompleted {
		return receipt, nil
	} // never release any newer fence on replay
	if err = s.checkBackupClaimLocked(opID, b); err != nil {
		return receipt, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	raw, _ := json.Marshal(receipt)
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=?,error_code=NULL,error_message=NULL WHERE operation_id=?`, string(domain.OpSucceeded), BackupCompleted, now, opID); err != nil {
		return receipt, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, opID, BackupCompletedEvent, string(raw), now); err != nil {
		return receipt, err
	}
	changed, err := s.db.Exec(`UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=? AND version=?`, b.SourceVM.VmID, opID, b.SourceVM.Version)
	if err != nil {
		return receipt, err
	}
	if count, _ := changed.RowsAffected(); count != 1 {
		return receipt, &policy.Error{Code: domain.CodeOwnership, Message: "backup source fence changed before commit"}
	}
	if err = s.backupCommitLocked(); err != nil {
		return receipt, err
	}
	committed = true
	return receipt, nil
}
