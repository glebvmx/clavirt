package store

import (
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// BackupPolicyActiveInput returns either the actual initial active owner, or
// validated historical stop/capture/start proof for an IO-free terminal replay.
// It does not claim a VM, create children or prepare a new checkpoint audit.
func (s *Store) BackupPolicyActiveInput(id, owner string, now time.Time) (vm domain.VmRecord, replay *BackupPolicyCheckpointIntent, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN`); err != nil {
		return
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	parent, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return
	}
	var worker policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &worker); err != nil {
		return
	}
	if worker.InitialState != domain.VmActive {
		err = policySlotErr("owned active capture requires original active lineage")
		return
	}
	if worker.Schema == 3 && parent.Stage == BackupPolicyBootDisabled {
		version, _, e := s.policyStopInputLocked(id, b, worker)
		if e != nil {
			err = e
			return
		}
		vm = *worker.OriginalVM
		vm.Version = version
		err = s.checkBackupVMLocked(BackupBinding{SourceVM: vm}, "")
		return
	}
	if parent.Stage != BackupPolicyWorkerClaimed {
		var intent BackupPolicyCheckpointIntent
		intent, err = s.policyCheckpointIntentLocked(id, b, parent)
		if err != nil {
			return
		}
		vm, replay = intent.Owner, &intent
	} else {
		var fence string
		vm, fence, err = s.backupVMAndFenceLocked(b.VMID)
		if err != nil {
			return
		}
		if vm.State != domain.VmActive || vm.Version != b.ExpectedVersion || vm.Name != worker.VMName || vm.NodeID != b.SourceNode || vm.LibvirtUUID != b.VMUUID || !vm.DataProtected || fence != "" {
			err = policySlotErr("original active owner/version/claim differs")
			return
		}
	}
	_, err = s.db.Exec(`COMMIT`)
	return
}

// CheckBackupPolicyPowerClaim validates the actual running child and unique
// physical-node audit against the immutable slot AND full pinned VM/resources.
// Both before and after host effects the DB must still have this same claim.
func (s *Store) CheckBackupPolicyPowerClaim(id, owner, childID string, phase domain.OpType, pinned domain.VmRecord, now time.Time) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN`); err != nil {
		return
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	parent, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return err
	}
	var worker policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &worker); err != nil {
		return
	}
	expected, stage, err := s.policyStopInputLocked(id, b, worker)
	if err != nil {
		return err
	}
	state := domain.VmActive
	switch phase {
	case domain.OpStop:
	case domain.OpStart:
		expected, err = s.policyCaptureVersionLocked(id, b, worker)
		if err != nil {
			return err
		}
		stage, state = BackupPolicyCaptureRecorded, domain.VmStopped
		var link BackupPolicyCaptureLink
		if err = s.policyAuditLocked(id, BackupPolicyCaptureLinked, &link); err != nil {
			return
		}
		var receipt BackupReceipt
		if err = s.policyAuditLocked(id, BackupPolicyCaptureRecorded, &receipt); err != nil {
			return
		}
		capture, readErr := s.getOperationLocked(link.ChildID)
		if readErr != nil {
			return readErr
		}
		binding, readErr := s.backupBindingLocked(link.ChildID)
		if readErr != nil {
			return readErr
		}
		derived, readErr := s.policyCaptureVersionLocked(id, b, worker)
		if readErr != nil {
			return readErr
		}
		captureToken, _ := BackupPolicyCaptureToken(b)
		if derived != expected || link.Schema != 1 || capture.OpType != domain.OpBackup || capture.VmID != b.VMID || capture.ClientToken != captureToken || capture.ExpectedVmVersion == nil || *capture.ExpectedVmVersion != expected || capture.CreatedAt < float64(worker.ClaimedAt.UnixNano())/1e9 || binding.HostUUID != b.SourceHost || !backupSame(binding.SourceVM, pinned) {
			return policySlotErr("owned completed capture lineage differs")
		}
		var actual BackupReceipt
		actual, err = s.backupReceiptLocked(capture.OperationID)
		if err != nil {
			return
		}
		if capture.Status != domain.OpSucceeded || capture.Stage != BackupCompleted || !backupSame(link.Binding, binding) || !backupSame(actual, receipt) || receipt.Target.NodeID != b.SourceNode || receipt.Target.HostUUID != b.SourceHost {
			return policySlotErr("owned local capture proof required before start")
		}
	default:
		return policySlotErr("owned start/stop phase required")
	}
	if worker.InitialState != domain.VmActive || parent.Stage != stage || pinned.Version != expected || pinned.State != state || pinned.VmID != b.VMID || pinned.Name != worker.VMName || pinned.NodeID != b.SourceNode || pinned.LibvirtUUID != b.VMUUID || !pinned.DataProtected {
		return policySlotErr("power execution source/phase differs")
	}
	child, err := s.getOperationLocked(childID)
	if err != nil {
		return
	}
	token, _ := BackupPolicyPowerToken(b, phase)
	if child.OpType != phase || child.VmID != b.VMID || child.Status != domain.OpRunning || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != expected || child.ClientToken != token || child.CreatedAt < float64(worker.ClaimedAt.UnixNano())/1e9 {
		return policySlotErr("owned running power child required")
	}
	if phase == domain.OpStop {
		afterOff, e := s.policyStopNotBeforeLocked(id, worker)
		if e != nil {
			return e
		}
		if child.CreatedAt < afterOff {
			return policySlotErr("stop child predates recorded boot OFF")
		}
	}
	if phase == domain.OpStart {
		var afterCapture float64
		if err = s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, BackupPolicyCaptureRecorded).Scan(&afterCapture); err != nil {
			return
		}
		if child.CreatedAt < afterCapture {
			return policySlotErr("start child predates recorded capture")
		}
	}
	initial, confirm := "host_stop", "host_confirm_shutoff"
	if phase == domain.OpStart {
		initial, confirm = "host_start", "host_confirm_running"
	}
	if child.Stage != initial && child.Stage != confirm {
		return policySlotErr("power child stage differs")
	}
	var physical PowerNodeBinding
	if err = s.policyAuditLocked(childID, PowerNodeBindingEvent, &physical); err != nil {
		return
	}
	if physical != (PowerNodeBinding{NodeID: b.SourceNode, HostUUID: b.SourceHost, LibvirtUUID: b.VMUUID, Name: worker.VMName}) {
		return policySlotErr("power execution physical binding differs")
	}
	if err = s.checkBackupVMLocked(BackupBinding{SourceVM: pinned}, childID); err != nil {
		return
	}
	_, err = s.db.Exec(`COMMIT`)
	return
}
