package store

import (
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// BackupPolicyStoppedCaptureVM validates the actual original stopped owner in
// one read snapshot. It grants no IO and does not admit or release a child.
func (s *Store) BackupPolicyStoppedCaptureVM(id, owner string, now time.Time) (vm domain.VmRecord, err error) {
	return s.BackupPolicyCaptureVM(id, owner, false, now)
}

// Active mode requires the completed owned stop child, never an observed-off
// guess. Both modes read actual worker/source/OCC/claims in one snapshot.
func (s *Store) BackupPolicyCaptureVM(id, owner string, active bool, now time.Time) (vm domain.VmRecord, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN`); err != nil {
		return vm, err
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	op, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return vm, err
	}
	firstStage := BackupPolicyWorkerClaimed
	initial := domain.VmStopped
	if active {
		firstStage, initial = BackupPolicyStopRecorded, domain.VmActive
	}
	if op.Stage != firstStage && op.Stage != BackupPolicyCaptureLinked && op.Stage != BackupPolicyCaptureRecorded {
		return vm, policySlotErr("slot is not in its original stopped capture phase")
	}
	var worker policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &worker); err != nil {
		return vm, err
	}
	expected, err := s.policyCaptureVersionLocked(id, b, worker)
	if err != nil {
		return vm, err
	}
	var fence string
	vm, fence, err = s.backupVMAndFenceLocked(b.VMID)
	if err != nil {
		return vm, err
	}
	if worker.InitialState != initial || vm.State != domain.VmStopped || vm.Name != worker.VMName || vm.NodeID != b.SourceNode || vm.LibvirtUUID != b.VMUUID || vm.Version != expected || !vm.DataProtected || fence != "" {
		return vm, policySlotErr("original stopped source/version/claim differs")
	}
	_, err = s.db.Exec(`COMMIT`)
	return vm, err
}
