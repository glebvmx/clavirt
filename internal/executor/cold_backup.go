package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdBackupSpec struct {
	VMID            string
	ExpectedVersion int
	IdempotencyKey  string
}
type ColdBackupResult struct {
	Operation domain.Operation     `json:"operation"`
	Receipt   *store.BackupReceipt `json:"receipt,omitempty"`
}

// ColdBackupCollector is server configuration, not a staff-supplied callback.
// No native implementation is enabled by the daemon in this increment.
// Collect must create/verify a new durable archive and preserve partial data;
// Revalidate must verify source and artifacts before any journal success.
// Both must invoke guard at their effect boundaries under the caller live lease.
type ColdBackupCollector interface {
	Target(context.Context) (store.BackupTarget, error)
	SourceIdentity(context.Context, domain.VmRecord) (ColdMigrateNodeIdentity, error)
	Collect(context.Context, string, store.BackupBinding, store.BackupTarget, func() error) (store.BackupReceipt, error)
	Revalidate(context.Context, string, store.BackupBinding, store.BackupReceipt, func() error) error
}

func (e *Executor) authorizeColdBackup(uuid string) error {
	if len(e.AllowColdBackupUUID) == 0 {
		return denyHostMutateErr()
	}
	if uuid == "" {
		return nil
	}
	id, err := ParseAllowHostMutateUUID(uuid)
	if err != nil {
		return denyHostMutateErr()
	}
	if _, ok := e.AllowColdBackupUUID[id]; !ok {
		return denyHostMutateErr()
	}
	return nil
}
func backupIntent(spec ColdBackupSpec) string {
	raw, _ := json.Marshal(struct {
		VMID    string `json:"vm_id"`
		Version int    `json:"expected_version"`
	}{spec.VMID, spec.ExpectedVersion})
	return string(raw)
}
func (e *Executor) CollectColdBackup(ctx context.Context, spec ColdBackupSpec) (ColdBackupResult, error) {
	return e.runColdBackup(ctx, spec, false, nil)
}
func (e *Executor) ResumeColdBackup(ctx context.Context, spec ColdBackupSpec) (ColdBackupResult, error) {
	return e.runColdBackup(ctx, spec, true, nil)
}

// Only server-owned policy composition supplies these extra restrictions.
// Ordinary backup admission/claim/collector checks remain mandatory.
type backupRunHooks struct {
	check    func() error
	target   func(store.BackupTarget) error
	admitted func(string) error
}

func (e *Executor) runColdBackup(ctx context.Context, spec ColdBackupSpec, resume bool, hooks *backupRunHooks) (result ColdBackupResult, err error) {
	checkParent := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if hooks != nil {
			return hooks.check()
		}
		return nil
	}
	if err = e.authorizeColdBackup(""); err != nil {
		return result, err
	}
	if spec.VMID == "" || spec.ExpectedVersion < 1 || spec.IdempotencyKey == "" {
		return result, &policy.Error{Code: domain.CodeUsage, Message: "backup VM/version/idempotency key required"}
	}
	if err = checkParent(); err != nil {
		return result, err
	}
	prior, lookupErr := e.Store.GetOperationByClientToken(spec.IdempotencyKey)
	var binding store.BackupBinding
	if lookupErr == nil {
		result.Operation = prior
		if err = store.MatchExistingClientToken(prior, domain.OpBackup, spec.VMID, backupIntent(spec)); err != nil {
			return result, err
		}
		binding, err = e.Store.BackupBinding(prior.OperationID)
		if err != nil {
			return result, err
		}
		if err = e.authorizeColdBackup(binding.SourceVM.LibvirtUUID); err != nil {
			return result, err
		}
		if prior.Status == domain.OpSucceeded && prior.Stage == store.BackupCompleted {
			receipt, err := e.Store.CommitColdBackup(prior.OperationID, binding)
			if err != nil {
				return result, err
			}
			result.Receipt = &receipt
			return result, checkParent()
		}
		if !resume {
			return result, nil
		} // running/blocked replay never starts another collector
		if prior.Status != domain.OpBlocked || prior.Stage != store.BackupSourceClaimed {
			return result, &policy.Error{Code: domain.CodeConflict, Message: "backup is not explicitly resumable"}
		}
	} else {
		var pe *policy.Error
		if !errors.As(lookupErr, &pe) || pe.Code != domain.CodeNotFound {
			return result, lookupErr
		}
		if resume {
			return result, &policy.Error{Code: domain.CodeNotFound, Message: "backup intent missing for resume"}
		}
	}
	collector := e.ColdBackupCollector
	if collector == nil {
		return result, &policy.Error{Code: domain.CodePolicyDeny, Message: "cold backup collector is not configured"}
	}
	vm, err := e.Store.GetVM(spec.VMID)
	if err != nil {
		return result, err
	}
	if err = e.authorizeColdBackup(vm.LibvirtUUID); err != nil {
		return result, err
	}
	if vm.Version != spec.ExpectedVersion {
		return result, &policy.Error{Code: domain.CodeOCC, Message: "backup VM version changed"}
	}
	if err = checkParent(); err != nil {
		return result, err
	}
	source, err := collector.SourceIdentity(ctx, vm)
	if err != nil {
		return result, err
	}
	id, identityErr := ParseAllowHostMutateUUID(source.HostUUID)
	if source.ID != vm.NodeID || source.ID == "" || identityErr != nil || id != source.HostUUID || id == "00000000-0000-0000-0000-000000000000" {
		return result, migrationOwnershipError("backup collector source differs from owner")
	}
	if err = checkParent(); err != nil {
		return result, err
	}
	target, err := collector.Target(ctx)
	if err != nil {
		return result, err
	}
	if err = target.Validate(); err != nil {
		return result, err
	}
	if hooks != nil {
		if err = hooks.target(target); err != nil {
			return result, err
		}
	}
	if resume && (binding.HostUUID != source.HostUUID || binding.SourceVM.NodeID != source.ID) {
		return result, migrationOwnershipError("backup resume source configuration changed")
	}
	if err = checkParent(); err != nil {
		return result, err
	}
	var op domain.Operation
	if resume {
		e.liveMu.Lock()
		if _, live := e.liveOps[prior.OperationID]; live {
			e.liveMu.Unlock()
			return result, &policy.Error{Code: domain.CodeConflict, Message: "backup owner is still live"}
		}
		if e.liveOps == nil {
			e.liveOps = map[string]struct{}{}
		}
		e.liveOps[prior.OperationID] = struct{}{}
		op, err = e.Store.ResumeColdBackup(prior.OperationID, binding)
		if err != nil {
			delete(e.liveOps, prior.OperationID)
		}
		e.liveMu.Unlock()
		if err != nil {
			return result, err
		}
	} else {
		// Reconcile cannot observe an admitted row without its process owner.
		e.liveMu.Lock()
		var reused bool
		op, binding, reused, err = e.Store.AdmitColdBackup(spec.IdempotencyKey, spec.VMID, spec.ExpectedVersion, source.ID, source.HostUUID)
		if err == nil && !reused {
			if e.liveOps == nil {
				e.liveOps = map[string]struct{}{}
			}
			e.liveOps[op.OperationID] = struct{}{}
		}
		e.liveMu.Unlock()
		if err != nil {
			return result, err
		}
		if reused {
			result.Operation = op
			if err = e.authorizeColdBackup(binding.SourceVM.LibvirtUUID); err != nil {
				return result, err
			}
			if op.Status == domain.OpSucceeded && op.Stage == store.BackupCompleted {
				receipt, readErr := e.Store.CommitColdBackup(op.OperationID, binding)
				if readErr != nil {
					return result, readErr
				}
				result.Receipt = &receipt
			}
			return result, checkParent()
		}
	}
	result.Operation = op
	defer e.endLive(op.OperationID)
	defer func() {
		if err != nil {
			blocked, blockErr := e.Store.BlockColdBackup(op.OperationID)
			if blockErr != nil {
				err = errors.Join(err, fmt.Errorf("backup block failed: %w", blockErr))
			} else {
				result.Operation = blocked
			}
		}
	}()
	guard := func() error {
		if err := checkParent(); err != nil {
			return err
		}
		if err := e.authorizeColdBackup(binding.SourceVM.LibvirtUUID); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !e.isLive(op.OperationID) {
			return &policy.Error{Code: domain.CodeConflict, Message: "backup process owner missing"}
		}
		return e.Store.CheckBackupClaim(op.OperationID, binding)
	}
	if err = guard(); err != nil {
		return result, err
	}
	if hooks != nil {
		if err = hooks.admitted(op.OperationID); err != nil {
			return result, err
		}
		if err = guard(); err != nil {
			return result, err
		}
	}
	if err = e.Store.BindColdBackupTarget(op.OperationID, binding, target); err != nil {
		return result, err
	}
	receipt, readErr := e.Store.BackupReceipt(op.OperationID)
	if readErr == sql.ErrNoRows {
		receipt, err = collector.Collect(ctx, op.OperationID, binding, target, guard)
		if err != nil {
			return result, err
		}
		if err = guard(); err != nil {
			return result, err
		}
		if err = e.Store.PrepareColdBackupReceipt(op.OperationID, binding, receipt); err != nil {
			return result, err
		}
	} else if readErr != nil {
		return result, readErr
	}
	if err = guard(); err != nil {
		return result, err
	}
	if err = collector.Revalidate(ctx, op.OperationID, binding, receipt, guard); err != nil {
		return result, err
	}
	if err = guard(); err != nil {
		return result, err
	}
	receipt, err = e.Store.CommitColdBackup(op.OperationID, binding)
	if err != nil {
		return result, err
	}
	result.Receipt = &receipt
	result.Operation, err = e.Store.GetOperation(op.OperationID)
	return result, err
}
