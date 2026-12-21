package store

import (
	"encoding/json"
	"regexp"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const BackupAborted = "backup_aborted"

// BackupAbortProof is a fresh trusted-server observation, never a staff DTO or
// archive proof. It authorizes abandoning a read-only capture, not VM mutation.
type BackupAbortProof struct {
	Schema        int    `json:"schema"`
	NodeID        string `json:"node_id"`
	HostUUID      string `json:"host_uuid"`
	VMID          string `json:"vm_id"`
	UUID          string `json:"libvirt_uuid"`
	Name          string `json:"libvirt_name"`
	Version       int    `json:"version"`
	State         string `json:"state"`
	Persistent    bool   `json:"persistent"`
	Autostart     bool   `json:"autostart"`
	AutostartOnce bool   `json:"autostart_once"`
	XMLSHA256     string `json:"xml_sha256"`
}

var backupAbortSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (p BackupAbortProof) Validate(b BackupBinding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	v := b.SourceVM
	if p.Schema != 1 || p.NodeID != v.NodeID || p.HostUUID != b.HostUUID || p.VMID != v.VmID || p.UUID != v.LibvirtUUID || p.Name != v.LibvirtName || p.Version != v.Version || p.State != "shutoff" || !p.Persistent || p.Autostart || p.AutostartOnce || !backupAbortSHA.MatchString(p.XMLSHA256) {
		return &policy.Error{Code: domain.CodeOwnership, Message: "backup abort requires fresh pinned persistent-off/no-auto source identity"}
	}
	return nil
}
func (s *Store) CheckBackupAbortClaim(opID string, b BackupBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	return s.checkBackupClaimStatusLocked(opID, b, domain.OpBlocked)
}

// AbortColdBackup atomically resolves only a blocked read-only capture and its
// own source fence. Caller must hold the executor owner and supply fresh proof.
// No successful archive is required, and no VM/artifact fields are modified.
func (s *Store) AbortColdBackup(opID string, b BackupBinding, proof BackupAbortProof) (domain.Operation, error) {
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
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return op, err
	}
	sealed, err := s.backupBindingLocked(opID)
	if err != nil {
		return op, err
	}
	intent, _ := json.Marshal(struct {
		VMID    string `json:"vm_id"`
		Version int    `json:"expected_version"`
	}{b.SourceVM.VmID, b.SourceVM.Version})
	if !backupSame(sealed, b) || op.OpType != domain.OpBackup || op.VmID != b.SourceVM.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != b.SourceVM.Version || op.Payload != string(intent) {
		return op, &policy.Error{Code: domain.CodeOwnership, Message: "backup abort original binding/intent differs"}
	}
	if op.Status == domain.OpResolved && op.Stage == BackupAborted {
		var raw string
		var original BackupAbortProof
		if err = s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, BackupAborted).Scan(&raw); err != nil {
			return op, err
		}
		if err = json.Unmarshal([]byte(raw), &original); err != nil {
			return op, err
		}
		return op, original.Validate(b) // historical read only, never touch a newer fence
	}
	if err = s.checkBackupClaimStatusLocked(opID, b, domain.OpBlocked); err != nil {
		return op, err
	}
	if err = proof.Validate(b); err != nil {
		return op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	raw, _ := json.Marshal(proof)
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=?,error_code=NULL,error_message=NULL WHERE operation_id=?`, string(domain.OpResolved), BackupAborted, now, opID); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, opID, BackupAborted, string(raw), now); err != nil {
		return op, err
	}
	changed, err := s.db.Exec(`UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=? AND version=?`, b.SourceVM.VmID, opID, b.SourceVM.Version)
	if err != nil {
		return op, err
	}
	if n, _ := changed.RowsAffected(); n != 1 {
		return op, &policy.Error{Code: domain.CodeOwnership, Message: "backup abort source fence changed"}
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, err
	}
	committed = true
	return s.getOperationLocked(opID)
}
