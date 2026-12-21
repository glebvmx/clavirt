package executor

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

// Additional private restrictions; ordinary Start/Stop retain their existing
// grants/claims/node routing and use nil hooks. No caller callback is exposed.
type powerRunHooks struct {
	before  func() error
	node    func(domain.VmRecord, PowerNode) error
	claimed func(string) error
}

func samePowerVM(a, b domain.VmRecord) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// CaptureActive is private, default closed, and has no public/runtime wiring.
// Only actual owned stop -> local capture -> start journal lineage qualifies.
// Failure never guesses recovery, retries IO or starts an originally stopped VM.
func (l *BackupPolicyMetadataLease) CaptureActive() (result ColdBackupResult, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.managedBoot {
		return result, denyHostMutateErr()
	}
	return l.captureActiveLocked()
}

func (l *BackupPolicyMetadataLease) captureActiveLocked() (result ColdBackupResult, err error) {
	if err = l.checkLocked(); err != nil {
		return
	}
	_, slot, err := l.e.Store.BackupPolicySlot(l.id)
	if err != nil {
		return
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
		uuid, err := ParseAllowHostMutateUUID(slot.VMUUID)
		if err != nil || uuid != slot.VMUUID {
			return denyHostMutateErr()
		}
		for _, grant := range []map[string]struct{}{l.e.AllowPolicyPowerUUID, l.e.AllowHostMutateUUID, l.e.AllowPolicyCaptureUUID} {
			if _, ok := grant[uuid]; !ok {
				return denyHostMutateErr()
			}
		}
		if l.e.ColdBackupCollector == nil {
			return denyHostMutateErr()
		}
		return l.e.authorizeColdBackup(uuid)
	}
	if err = check(); err != nil {
		return
	}
	vm, replay, err := l.e.Store.BackupPolicyActiveInput(l.id, l.owner, l.e.policyWorkerNow())
	if err != nil {
		return
	}
	if replay != nil {
		result.Operation, err = l.e.Store.GetOperation(replay.CaptureID)
		if err == nil {
			result.Receipt = &replay.Receipt
			err = check()
		}
		return
	}
	// Reject impossible local capture/configuration before taking a running VM
	// down. The actual source/target/claim are revalidated by the child later.
	cold := vm
	cold.State = domain.VmStopped
	if err = (store.BackupBinding{Schema: 1, HostUUID: slot.SourceHost, SourceVM: cold}).Validate(); err != nil {
		return
	}
	if err = check(); err != nil {
		return
	}
	target, err := l.e.ColdBackupCollector.Target(ctx)
	if err != nil {
		return result, err
	}
	if err = target.Validate(); err != nil {
		return
	}
	if target.NodeID != slot.SourceNode || target.HostUUID != slot.SourceHost {
		return result, migrationOwnershipError("active capture requires its local source archive")
	}
	if err = check(); err != nil {
		return
	}
	// Unknown host/capture outcomes preserve all actual child claims/receipts.
	defer func() {
		if err != nil {
			_, blockErr := l.e.Store.BlockBackupPolicySlot(l.id)
			err = errors.Join(err, blockErr)
		}
	}()
	power := func(phase domain.OpType, pinned domain.VmRecord) (domain.Operation, error) {
		hooks := &powerRunHooks{before: check}
		hooks.node = func(actual domain.VmRecord, node PowerNode) error {
			if err := check(); err != nil {
				return err
			}
			if node.NodeID != slot.SourceNode || node.HostUUID != slot.SourceHost || !samePowerVM(actual, pinned) {
				return migrationOwnershipError("owned power node/source differs")
			}
			return nil
		}
		hooks.claimed = func(child string) error {
			if err := check(); err != nil {
				return err
			}
			if !l.e.isLive(child) {
				return migrationOwnershipError("owned power process absent")
			}
			if err := l.e.Store.CheckBackupPolicyPowerClaim(l.id, l.owner, child, phase, pinned, l.e.policyWorkerNow()); err != nil {
				return err
			}
			return check()
		}
		token, err := store.BackupPolicyPowerToken(slot, phase)
		if err != nil {
			return domain.Operation{}, err
		}
		if phase == domain.OpStop {
			return l.e.stopWithPolicyHooks(pinned.VmID, pinned.Version, token, hooks)
		}
		return l.e.startWithPolicyHooks(pinned.VmID, pinned.Version, token, hooks)
	}
	stopped, err := power(domain.OpStop, vm)
	if err != nil {
		return result, err
	}
	if err = check(); err != nil {
		return
	}
	if _, err = l.e.Store.RecordBackupPolicyPower(l.id, l.owner, stopped.OperationID, domain.OpStop, l.e.policyWorkerNow()); err != nil {
		return
	}
	result, err = l.captureStoppedLocked(true)
	if err != nil {
		return
	}
	if err = check(); err != nil {
		return
	}
	vm.Version++
	vm.State = domain.VmStopped
	started, err := power(domain.OpStart, vm)
	if err != nil {
		return result, err
	}
	if err = check(); err != nil {
		return
	}
	_, err = l.e.Store.RecordBackupPolicyPower(l.id, l.owner, started.OperationID, domain.OpStart, l.e.policyWorkerNow())
	return
}
