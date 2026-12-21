package executor

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) authorizePolicyBoot(uuid string) error {
	if e == nil || !e.DenyHostMutate {
		return denyHostMutateErr()
	}
	for _, g := range []map[string]struct{}{e.AllowPolicyBootUUID, e.AllowBootPolicyUUID, e.AllowPolicyPowerUUID} {
		if _, ok := g[uuid]; !ok {
			return denyHostMutateErr()
		}
	}
	return nil
}

// Private execution, not an HTTP API or config loader. A fresh metadata lease
// and ordinary boot/power grants alone never enable this operation.
func (l *BackupPolicyMetadataLease) runBootPolicy(provider ConfiguredBootPolicy, on bool) (out domain.Operation, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.runBootPolicyLocked(provider, on)
}

func (l *BackupPolicyMetadataLease) runBootPolicyLocked(provider ConfiguredBootPolicy, on bool) (out domain.Operation, err error) {
	if provider == nil {
		return out, denyHostMutateErr()
	}
	binding := provider.Binding()
	check := func() error {
		if err := l.checkLocked(); err != nil {
			return err
		}
		if provider.Binding() != binding {
			return migrationOwnershipError("policy boot provider changed")
		}
		return l.e.authorizePolicyBoot(binding.UUID)
	}
	if err = check(); err != nil {
		return
	}
	_, slot, err := l.e.Store.BackupPolicySlot(l.id)
	if err != nil {
		return
	}
	token, err := store.BackupPolicyBootToken(slot, on)
	if err != nil {
		return
	}
	// Preserve unknown children. An ordinary retry may link an already completed
	// original child after a metadata commit failure, but never rerun its setter.
	prior, getErr := l.e.Store.GetOperationByClientToken(token)
	var notFound *policy.Error
	if getErr != nil && !(errors.As(getErr, &notFound) && notFound.Code == domain.CodeNotFound) {
		return out, getErr
	}
	if getErr == nil {
		raw, _ := json.Marshal(binding)
		if prior.Payload != string(raw) {
			return prior, migrationOwnershipError("policy boot replay profile differs")
		}
		if prior.Status != domain.OpSucceeded {
			return prior, migrationOwnershipError("original policy boot outcome requires explicit recovery")
		}
		link, linkErr := l.e.Store.RecordBackupPolicyBoot(l.id, l.owner, prior.OperationID, on, l.e.policyWorkerNow())
		if linkErr != nil {
			return prior, linkErr
		}
		if link.Binding != binding {
			return prior, migrationOwnershipError("policy boot replay profile differs")
		}
		return prior, check()
	}
	_, derived, err := l.e.Store.BackupPolicyBootInput(l.id, l.owner, on, l.e.policyWorkerNow())
	if err != nil {
		return
	}
	if derived != binding {
		return out, migrationOwnershipError("policy boot phase/profile differs")
	}
	ctx, cancel := context.WithDeadline(l.ctx, l.deadline)
	defer cancel()
	defer func() {
		if err != nil {
			_, blockErr := l.e.Store.BlockBackupPolicySlot(l.id)
			err = errors.Join(err, blockErr)
		}
	}()
	hooks := &bootPolicyRunHooks{before: check, claimed: func(child string) error {
		if err := check(); err != nil {
			return err
		}
		if !l.e.isLive(child) {
			return migrationOwnershipError("policy boot child process absent")
		}
		return l.e.Store.CheckBackupPolicyBootClaim(l.id, l.owner, child, on, binding, l.e.policyWorkerNow())
	}}
	out, err = l.e.configureBootPolicy(ctx, binding.VMID, binding.ProfileSHA256, token, binding.ExpectedVersion, false, provider, hooks)
	if err != nil {
		return
	}
	if err = check(); err != nil {
		return
	}
	_, err = l.e.Store.RecordBackupPolicyBoot(l.id, l.owner, out.OperationID, on, l.e.policyWorkerNow())
	return
}

// Explicit recovery of exactly one original child. It can settle an already
// claimed setter after its old capture lease expires, but never reclaims the
// parent, starts capture/power, advances the slot or releases a foreign fence.
func (e *Executor) resumeBackupPolicyBoot(ctx context.Context, id, childID string, provider ConfiguredBootPolicy) (out domain.Operation, err error) {
	if provider == nil || id == "" || childID == "" || id == childID {
		return out, denyHostMutateErr()
	}
	binding := provider.Binding()
	if err = e.authorizePolicyBoot(binding.UUID); err != nil {
		return
	}
	if err = ctx.Err(); err != nil {
		return
	}
	e.liveMu.Lock()
	if _, busy := e.liveOps[id]; busy {
		e.liveMu.Unlock()
		return out, migrationOwnershipError("policy parent process still live")
	}
	if _, busy := e.liveOps[childID]; busy {
		e.liveMu.Unlock()
		return out, migrationOwnershipError("policy boot child process still live")
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[id] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(id)
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !e.isLive(id) || provider.Binding() != binding {
			return migrationOwnershipError("original boot recovery process/profile changed")
		}
		if err := e.authorizePolicyBoot(binding.UUID); err != nil {
			return err
		}
		return e.Store.CheckBackupPolicyBootRecovery(id, childID, binding.Autostart, binding)
	}
	if err = check(); err != nil {
		return
	}
	out, err = e.Store.GetOperation(childID)
	if err != nil {
		return
	}
	hooks := &bootPolicyRunHooks{before: check, claimed: func(child string) error {
		if child != childID || !e.isLive(child) {
			return migrationOwnershipError("original boot recovery child differs")
		}
		return check()
	}}
	return e.configureBootPolicy(ctx, binding.VMID, binding.ProfileSHA256, out.ClientToken, binding.ExpectedVersion, true, provider, hooks)
}
