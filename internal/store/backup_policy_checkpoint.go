package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const BackupPolicyCheckpointPrepared = "backup_policy_checkpoint_prepared"

// Server-derived metadata before snapshot IO; never a caller-provided CP proof.
type BackupPolicyCheckpointIntent struct {
	Schema          int                    `json:"schema"`
	SlotOperationID string                 `json:"slot_operation_id"`
	Slot            BackupPolicySlotIntent `json:"slot"`
	Key             string                 `json:"key"`
	Owner           domain.VmRecord        `json:"owner"`
	CaptureID       string                 `json:"capture_operation_id"`
	Receipt         BackupReceipt          `json:"backup_receipt"`
}

func BackupPolicyCheckpointKey(b BackupPolicySlotIntent) (string, error) {
	key, err := b.Key()
	if err != nil {
		return "", err
	}
	return "backup-policy:" + key + ":checkpoint", nil
}

func (s *Store) policyCheckpointIntentLocked(id string, b BackupPolicySlotIntent, parent domain.Operation) (BackupPolicyCheckpointIntent, error) {
	var out BackupPolicyCheckpointIntent
	var w policyWorker
	if err := s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &w); err != nil {
		return out, err
	}
	expected, err := s.policyCaptureVersionLocked(id, b, w)
	if err != nil {
		return out, err
	}
	stage := BackupPolicyCaptureRecorded
	state := domain.VmStopped
	if w.InitialState == domain.VmActive {
		stage, state = BackupPolicyPowerRestored, domain.VmActive
	}
	if w.Schema == 3 {
		stage = BackupPolicyBootRestored
	}
	if parent.Stage != stage && parent.Stage != BackupPolicyCheckpointPrepared && parent.Stage != BackupPolicyPublicationVerifying && parent.Stage != BackupPolicyPublicationRecorded {
		return out, policySlotErr("owned capture/power outcome required before checkpoint")
	}
	var capture BackupPolicyCaptureLink
	if err = s.policyAuditLocked(id, BackupPolicyCaptureLinked, &capture); err != nil {
		return out, err
	}
	child, err := s.getOperationLocked(capture.ChildID)
	if err != nil {
		return out, err
	}
	binding, err := s.backupBindingLocked(capture.ChildID)
	if err != nil {
		return out, err
	}
	token, _ := BackupPolicyCaptureToken(b)
	if capture.Schema != 1 || !backupSame(capture.Binding, binding) || child.OpType != domain.OpBackup || child.Status != domain.OpSucceeded || child.Stage != BackupCompleted || child.VmID != b.VMID || child.ClientToken != token || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != expected || child.CreatedAt < float64(w.ClaimedAt.UnixNano())/1e9 || binding.HostUUID != b.SourceHost || binding.SourceVM.Version != expected || binding.SourceVM.NodeID != b.SourceNode || binding.SourceVM.LibvirtUUID != b.VMUUID || binding.SourceVM.Name != w.VMName {
		return out, policySlotErr("checkpoint selected capture journal differs")
	}
	receipt, err := s.backupReceiptLocked(capture.ChildID)
	if err != nil {
		return out, err
	}
	var recorded BackupReceipt
	if err = s.policyAuditLocked(id, BackupPolicyCaptureRecorded, &recorded); err != nil {
		return out, err
	}
	if !backupSame(recorded, receipt) || receipt.Target.HostUUID != b.SourceHost || receipt.Target.NodeID != b.SourceNode {
		return out, policySlotErr("checkpoint requires recorded local source receipt")
	}
	if w.InitialState == domain.VmActive {
		var start BackupPolicyPowerLink
		if err = s.policyAuditLocked(id, BackupPolicyPowerRestored, &start); err != nil {
			return out, err
		}
		var afterCapture float64
		if err = s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, BackupPolicyCaptureRecorded).Scan(&afterCapture); err != nil {
			return out, err
		}
		proof, err := s.policyPowerProofLocked(b, w, start.ChildID, domain.OpStart, expected, afterCapture)
		if err != nil {
			return out, err
		}
		if !backupSame(proof, start) {
			return out, policySlotErr("checkpoint restored-power proof differs")
		}
		expected++
	}
	if w.Schema == 3 {
		if err = s.policyBootRestoredLocked(id, b, w, expected); err != nil {
			return out, err
		}
		expected++
	}
	vm, fence, err := s.backupVMAndFenceLocked(b.VMID)
	if err != nil {
		return out, err
	}
	// A lifecycle-only lineage must preserve all source resources and retention.
	pinned := binding.SourceVM
	pinned.Version, pinned.State = expected, state
	if !vm.DataProtected || fence != "" || !backupSame(vm, pinned) {
		return out, policySlotErr("checkpoint owner/resources changed beyond owned lineage")
	}
	key, err := BackupPolicyCheckpointKey(b)
	if err != nil {
		return out, err
	}
	return BackupPolicyCheckpointIntent{1, id, b, key, vm, capture.ChildID, receipt}, nil
}

// PrepareBackupPolicyCheckpoint atomically pins the exact source snapshot
// request derived from actual owned journal phases. It does not create a CP
// snapshot, publication or completed policy. Replay rechecks current ownership.
func (s *Store) PrepareBackupPolicyCheckpoint(id, owner string, now time.Time) (BackupPolicyCheckpointIntent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var intent BackupPolicyCheckpointIntent
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return intent, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	parent, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return intent, err
	}
	intent, err = s.policyCheckpointIntentLocked(id, b, parent)
	if err != nil {
		return intent, err
	}
	var prior BackupPolicyCheckpointIntent
	err = s.policyAuditLocked(id, BackupPolicyCheckpointPrepared, &prior)
	if err == nil {
		if !backupSame(prior, intent) {
			return intent, policySlotErr("checkpoint intent changed")
		}
		return prior, nil
	}
	if err != sql.ErrNoRows {
		return intent, err
	}
	if parent.Stage == BackupPolicyPublicationVerifying || parent.Stage == BackupPolicyPublicationRecorded {
		return intent, policySlotErr("advanced outcome lost its original checkpoint intent")
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return intent, err
	}
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyCheckpointPrepared, string(raw), stamp); err != nil {
		return intent, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, BackupPolicyCheckpointPrepared, stamp, id); err != nil {
		return intent, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return intent, err
	}
	committed = true
	return intent, nil
}
