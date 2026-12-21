package executor

import (
	"context"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

// CaptureStopped executes the existing cold-backup child only for an originally
// stopped VM. It neither stops/restarts a VM nor completes policy protection.
// This private entrypoint has no CLI, public API or default runtime wiring.
func (l *BackupPolicyMetadataLease) CaptureStopped() (result ColdBackupResult, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.captureStoppedLocked(false)
}

// Caller holds the original metadata lease; active mode requires actual owned
// stop lineage and never weakens CaptureStopped's originally-stopped contract.
func (l *BackupPolicyMetadataLease) captureStoppedLocked(active bool) (result ColdBackupResult, err error) {
	if err = l.checkLocked(); err != nil {
		return result, err
	}
	_, slot, err := l.e.Store.BackupPolicySlot(l.id)
	if err != nil {
		return result, err
	}
	authorize := func() error {
		uuid, err := ParseAllowHostMutateUUID(slot.VMUUID)
		if err != nil || uuid != slot.VMUUID {
			return denyHostMutateErr()
		}
		if _, ok := l.e.AllowPolicyCaptureUUID[uuid]; !ok {
			return denyHostMutateErr()
		}
		return l.e.authorizeColdBackup(uuid)
	}
	if err = authorize(); err != nil {
		return result, err
	}
	if l.e.ColdBackupCollector == nil {
		return result, denyHostMutateErr()
	}
	vm, err := l.e.Store.BackupPolicyCaptureVM(l.id, l.owner, active, l.e.policyWorkerNow())
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithDeadline(l.ctx, l.deadline)
	defer cancel()
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := l.checkLocked(); err != nil {
			return err
		}
		return authorize()
	}
	if err = check(); err != nil {
		return result, err
	}
	// From here callbacks may have observed source IO. Any ambiguity retains
	// the outer attempt as unknown; normal child handling retains its VM fence.
	defer func() {
		if err != nil {
			_, blockErr := l.e.Store.BlockBackupPolicySlot(l.id)
			err = errors.Join(err, blockErr)
		}
	}()
	hooks := &backupRunHooks{check: check}
	hooks.target = func(target store.BackupTarget) error {
		if target.NodeID != slot.SourceNode || target.HostUUID != slot.SourceHost {
			return migrationOwnershipError("policy capture requires its local source archive")
		}
		return check()
	}
	hooks.admitted = func(id string) error {
		if l.e.FaultHold != nil {
			l.e.FaultHold("before_policy_capture_link")
		}
		if err := check(); err != nil {
			return err
		}
		_, err := l.e.Store.AttachBackupPolicyCapture(l.id, l.owner, id, l.e.policyWorkerNow())
		return err
	}
	token, err := store.BackupPolicyCaptureToken(slot)
	if err != nil {
		return result, err
	}
	result, err = l.e.runColdBackup(ctx, ColdBackupSpec{VMID: vm.VmID, ExpectedVersion: vm.Version, IdempotencyKey: token}, false, hooks)
	if err != nil {
		return result, err
	}
	if err = check(); err != nil {
		return result, err
	}
	if result.Operation.Status != domain.OpSucceeded || result.Receipt == nil {
		return result, migrationOwnershipError("owned capture is incomplete; no automatic resume")
	}
	// Terminal child replay performs no collector IO; actual journal linkage
	// and receipt are still rechecked before recording the historical outcome.
	if _, err = l.e.Store.AttachBackupPolicyCapture(l.id, l.owner, result.Operation.OperationID, l.e.policyWorkerNow()); err != nil {
		return result, err
	}
	_, err = l.e.Store.RecordBackupPolicyCapture(l.id, l.owner, l.e.policyWorkerNow())
	return result, err
}
