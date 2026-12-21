package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const BackupPolicyStopRecorded = "backup_policy_stop_recorded"
const BackupPolicyPowerRestored = "backup_policy_power_restored"

type BackupPolicyPowerLink struct {
	Schema          int              `json:"schema"`
	Phase           domain.OpType    `json:"phase"`
	ChildID         string           `json:"child_id"`
	ExpectedVersion int              `json:"expected_version"`
	Binding         PowerNodeBinding `json:"binding"`
}

func BackupPolicyPowerToken(b BackupPolicySlotIntent, phase domain.OpType) (string, error) {
	if phase != domain.OpStop && phase != domain.OpStart {
		return "", policySlotErr("owned stop/start phase required")
	}
	key, err := b.Key()
	if err != nil {
		return "", err
	}
	return "backup-policy:" + key + ":" + string(phase), nil
}

// Power lineage is read from completed journal children. It never executes power
// operations, changes VM claims, or accepts a caller-supplied success/version.
func (s *Store) policyPowerProofLocked(b BackupPolicySlotIntent, w policyWorker, childID string, phase domain.OpType, expected int, notBefore float64) (BackupPolicyPowerLink, error) {
	var link BackupPolicyPowerLink
	child, err := s.getOperationLocked(childID)
	if err != nil {
		return link, err
	}
	token, err := BackupPolicyPowerToken(b, phase)
	if err != nil {
		return link, err
	}
	if !w.valid() || w.InitialState != domain.VmActive || child.OpType != phase || child.VmID != b.VMID || child.ClientToken != token || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != expected || child.CreatedAt < notBefore || child.Status != domain.OpSucceeded || child.Stage != "done" {
		return link, policySlotErr("owned completed power child required")
	}
	var binding PowerNodeBinding
	if err = s.policyAuditLocked(childID, PowerNodeBindingEvent, &binding); err != nil {
		return link, err
	}
	if binding.NodeID != b.SourceNode || binding.HostUUID != b.SourceHost || binding.LibvirtUUID != b.VMUUID || binding.Name != w.VMName {
		return link, policySlotErr("power child source identity differs")
	}
	return BackupPolicyPowerLink{1, phase, childID, expected, binding}, nil
}

func (s *Store) policyCaptureVersionLocked(id string, b BackupPolicySlotIntent, w policyWorker) (int, error) {
	if !w.valid() {
		return 0, policySlotErr("legacy worker lacks initial power proof")
	}
	if w.InitialState == domain.VmStopped {
		return b.ExpectedVersion, nil
	}
	if w.InitialState != domain.VmActive {
		return 0, policySlotErr("unsupported original power state")
	}
	stopVersion, _, err := s.policyStopInputLocked(id, b, w)
	if err != nil {
		return 0, err
	}
	var stop BackupPolicyPowerLink
	if err := s.policyAuditLocked(id, BackupPolicyStopRecorded, &stop); err != nil {
		return 0, err
	}
	notBefore, err := s.policyStopNotBeforeLocked(id, w)
	if err != nil {
		return 0, err
	}
	proof, err := s.policyPowerProofLocked(b, w, stop.ChildID, domain.OpStop, stopVersion, notBefore)
	if err != nil {
		return 0, err
	}
	if !backupSame(stop, proof) {
		return 0, policySlotErr("owned stop proof changed")
	}
	return stopVersion + 1, nil
}

// RecordBackupPolicyPower derives the next OCC version from the immutable slot
// and actual child journal. The parent remains running after restored power.
func (s *Store) RecordBackupPolicyPower(id, owner, childID string, phase domain.OpType, now time.Time) (BackupPolicyPowerLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var link BackupPolicyPowerLink
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return link, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	parent, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return link, err
	}
	var w policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &w); err != nil {
		return link, err
	}
	expected := b.ExpectedVersion
	event := BackupPolicyStopRecorded
	state := domain.VmStopped
	notBefore := float64(w.ClaimedAt.UnixNano()) / 1e9
	switch phase {
	case domain.OpStop:
		var stage string
		expected, stage, err = s.policyStopInputLocked(id, b, w)
		if err != nil {
			return link, err
		}
		notBefore, err = s.policyStopNotBeforeLocked(id, w)
		if err != nil {
			return link, err
		}
		if parent.Stage != stage && parent.Stage != BackupPolicyStopRecorded {
			return link, policySlotErr("stop phase already passed")
		}
	case domain.OpStart:
		if parent.Stage != BackupPolicyCaptureRecorded && parent.Stage != BackupPolicyPowerRestored {
			return link, policySlotErr("capture proof required before restart")
		}
		expected, err = s.policyCaptureVersionLocked(id, b, w)
		if err != nil {
			return link, err
		}
		var receipt BackupReceipt
		if err = s.policyAuditLocked(id, BackupPolicyCaptureRecorded, &receipt); err != nil {
			return link, err
		}
		var capture BackupPolicyCaptureLink
		if err = s.policyAuditLocked(id, BackupPolicyCaptureLinked, &capture); err != nil {
			return link, err
		}
		// Re-read the immutable terminal child proof even though current VM is now
		// active. policyCaptureLocked checks current stopped state and cannot be used.
		actual, err := s.backupReceiptLocked(capture.ChildID)
		if err != nil {
			return link, err
		}
		child, err := s.getOperationLocked(capture.ChildID)
		if err != nil {
			return link, err
		}
		binding, err := s.backupBindingLocked(capture.ChildID)
		if err != nil {
			return link, err
		}
		token, _ := BackupPolicyCaptureToken(b)
		if child.OpType != domain.OpBackup || child.Status != domain.OpSucceeded || child.Stage != BackupCompleted || child.VmID != b.VMID || child.ClientToken != token || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != expected || capture.Schema != 1 || !backupSame(capture.Binding, binding) || binding.SourceVM.Version != expected || binding.SourceVM.LibvirtUUID != b.VMUUID || binding.SourceVM.NodeID != b.SourceNode || binding.HostUUID != b.SourceHost || !backupSame(actual, receipt) || receipt.SourceVersion != expected || receipt.Target.HostUUID != b.SourceHost || receipt.Target.NodeID != b.SourceNode {
			return link, policySlotErr("linked local capture proof differs")
		}
		if err = s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, BackupPolicyCaptureRecorded).Scan(&notBefore); err != nil {
			return link, err
		}
		event, state = BackupPolicyPowerRestored, domain.VmActive
	default:
		return link, policySlotErr("owned stop/start phase required")
	}
	link, err = s.policyPowerProofLocked(b, w, childID, phase, expected, notBefore)
	if err != nil {
		return link, err
	}
	vm, fence, err := s.backupVMAndFenceLocked(b.VMID)
	if err != nil {
		return link, err
	}
	if vm.Version != expected+1 || vm.State != state || vm.NodeID != b.SourceNode || vm.LibvirtUUID != b.VMUUID || vm.Name != w.VMName || !vm.DataProtected || fence != "" {
		return link, policySlotErr("power child current source/OCC/fence differs")
	}
	var prior BackupPolicyPowerLink
	err = s.policyAuditLocked(id, event, &prior)
	if err == nil {
		if !backupSame(prior, link) {
			return link, policySlotErr("power phase already linked")
		}
		return prior, nil
	}
	if err != sql.ErrNoRows {
		return link, err
	}
	raw, _ := json.Marshal(link)
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, event, string(raw), stamp); err != nil {
		return link, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, event, stamp, id); err != nil {
		return link, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return link, err
	}
	committed = true
	return link, nil
}
