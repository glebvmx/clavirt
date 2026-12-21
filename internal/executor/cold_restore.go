package executor

import (
	"context"
	"database/sql"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdRestoreArtifactProvider interface {
	SourceIdentity(context.Context, domain.VmRecord) (ColdMigrateNodeIdentity, error)
	Open(context.Context, store.RestoreBinding, func() error) (ColdRestoreArtifactLease, error)
}
type ColdRestoreArtifactLease interface {
	Verify(context.Context, func() error) (store.RestoreArtifactReceipt, error)
	Close() error
}
type ColdRestoreSpec struct {
	VMID              string
	ExpectedVersion   int
	BackupOperationID string
	IdempotencyKey    string
}
type ColdRestoreArtifactResult struct {
	Operation domain.Operation              `json:"operation"`
	Artifacts *store.RestoreArtifactReceipt `json:"artifacts,omitempty"`
	Target    *store.RestoreTargetReceipt   `json:"target,omitempty"`
	Copied    bool                          `json:"copied"`
}

func (e *Executor) authorizeColdRestore(uuid string) error {
	if len(e.AllowColdRestoreUUID) == 0 {
		return denyHostMutateErr()
	}
	if uuid == "" {
		return nil
	}
	id, err := ParseAllowHostMutateUUID(uuid)
	if err != nil {
		return denyHostMutateErr()
	}
	if _, ok := e.AllowColdRestoreUUID[id]; !ok {
		return denyHostMutateErr()
	}
	return nil
}

// Preparation only. Successful artifact verification ends BLOCKED with its
// fence retained. Public phases dispatch through ExecuteColdRestore.
// Target preparation is still internal and leaves the same BLOCKED fence.
type ColdRestoreTargetLease interface {
	PrepareTarget(context.Context, string, store.RestoreArtifactReceipt, func() error) (store.RestoreTargetReceipt, error)
	VerifyTarget(context.Context, store.RestoreArtifactReceipt, store.RestoreTargetReceipt, func() error) error
}

// Internal transfer only; success retains the source fence/BLOCKED state.
func (e *Executor) UploadColdRestoreTarget(ctx context.Context, spec ColdRestoreSpec, resume bool) (ColdRestoreArtifactResult, error) {
	return e.prepareColdRestore(ctx, spec, resume, 2)
}
func (e *Executor) PrepareColdRestoreTarget(ctx context.Context, spec ColdRestoreSpec, resume bool) (ColdRestoreArtifactResult, error) {
	return e.prepareColdRestore(ctx, spec, resume, 1)
}
func (e *Executor) PrepareColdRestoreArtifacts(ctx context.Context, spec ColdRestoreSpec, resume bool) (ColdRestoreArtifactResult, error) {
	return e.prepareColdRestore(ctx, spec, resume, 0)
}
func (e *Executor) prepareColdRestore(ctx context.Context, spec ColdRestoreSpec, resume bool, mode int) (result ColdRestoreArtifactResult, err error) {
	if err = e.authorizeColdRestore(""); err != nil {
		return result, err
	}
	if spec.VMID == "" || spec.ExpectedVersion < 1 || spec.BackupOperationID == "" || spec.IdempotencyKey == "" {
		return result, &policy.Error{Code: domain.CodeUsage, Message: "restore VM/version/backup/key required"}
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	provider := e.ColdRestoreArtifacts
	if provider == nil {
		return result, &policy.Error{Code: domain.CodePolicyDeny, Message: "restore artifacts provider absent"}
	}
	vm, err := e.Store.GetVM(spec.VMID)
	if err != nil {
		return result, err
	}
	if err = e.authorizeColdRestore(vm.LibvirtUUID); err != nil {
		return result, err
	}
	id, err := provider.SourceIdentity(ctx, vm)
	if err != nil {
		return result, err
	}
	host, parseErr := ParseAllowHostMutateUUID(id.HostUUID)
	if id.ID != vm.NodeID || parseErr != nil || host != id.HostUUID || host == "00000000-0000-0000-0000-000000000000" {
		return result, migrationOwnershipError("restore provider owner differs")
	}
	_, lookupErr := e.Store.GetOperationByClientToken(spec.IdempotencyKey)
	var binding store.RestoreBinding
	var op domain.Operation
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if lookupErr == nil {
		op, binding, _, err = e.Store.AdmitColdRestore(spec.IdempotencyKey, spec.VMID, spec.ExpectedVersion, spec.BackupOperationID, id.ID, id.HostUUID)
		if err == nil {
			result.Operation = op
			if !resume {
				proof, readErr := e.Store.RestoreArtifacts(op.OperationID)
				if readErr == nil {
					result.Artifacts = &proof
				} else if readErr != sql.ErrNoRows {
					e.liveMu.Unlock()
					return result, readErr
				}
				target, readTargetErr := e.Store.RestoreTarget(op.OperationID)
				if readTargetErr == nil {
					result.Target = &target
					result.Copied, readTargetErr = e.Store.RestoreCopyVerified(op.OperationID)
					if readTargetErr != nil {
						e.liveMu.Unlock()
						return result, readTargetErr
					}
				} else if readTargetErr != sql.ErrNoRows {
					e.liveMu.Unlock()
					return result, readTargetErr
				}
				e.liveMu.Unlock()
				return result, nil
			}
			if _, live := e.liveOps[op.OperationID]; live {
				err = &policy.Error{Code: domain.CodeConflict, Message: "restore executor still live"}
			} else if binding.CurrentOwner.HostUUID != id.HostUUID || binding.CurrentOwner.SourceVM.NodeID != id.ID {
				err = migrationOwnershipError("restore resume repinned")
			} else {
				operationID := op.OperationID
				e.liveOps[operationID] = struct{}{}
				op, err = e.Store.ResumeColdRestore(operationID, binding)
				if err != nil {
					delete(e.liveOps, operationID)
				}
			}
		}
	} else if !isNotFound(lookupErr) {
		err = lookupErr
	} else if resume {
		err = &policy.Error{Code: domain.CodeNotFound, Message: "restore intent missing"}
	} else {
		var reused bool
		op, binding, reused, err = e.Store.AdmitColdRestore(spec.IdempotencyKey, spec.VMID, spec.ExpectedVersion, spec.BackupOperationID, id.ID, id.HostUUID)
		if err == nil && !reused {
			e.liveOps[op.OperationID] = struct{}{}
		} else if err == nil {
			result.Operation = op
			proof, readErr := e.Store.RestoreArtifacts(op.OperationID)
			if readErr == nil {
				result.Artifacts = &proof
			} else if readErr != sql.ErrNoRows {
				e.liveMu.Unlock()
				return result, readErr
			}
			e.liveMu.Unlock()
			return result, nil
		}
	}
	e.liveMu.Unlock()
	result.Operation = op
	if err != nil {
		return result, err
	}
	defer e.endLive(op.OperationID)
	defer func() {
		if err != nil {
			blocked, blockErr := e.Store.BlockColdRestore(op.OperationID)
			if blockErr != nil {
				err = errors.Join(err, blockErr)
			} else {
				result.Operation = blocked
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.authorizeColdRestore(binding.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
			return err
		}
		if !e.isLive(op.OperationID) {
			return migrationOwnershipError("restore live owner missing")
		}
		return e.Store.CheckRestoreClaim(op.OperationID, binding)
	}
	if err = guard(); err != nil {
		return result, err
	}
	lease, err := provider.Open(ctx, binding, guard)
	if err != nil {
		return result, err
	}
	if lease == nil {
		return result, migrationOwnershipError("restore artifact lease absent")
	}
	defer func() {
		if closeErr := lease.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	proof, err := lease.Verify(ctx, guard)
	if err != nil {
		return result, err
	}
	if err = guard(); err != nil {
		return result, err
	}
	if err = e.Store.PrepareRestoreArtifacts(op.OperationID, binding, proof); err != nil {
		return result, err
	}
	if err = guard(); err != nil {
		return result, err
	}
	if mode >= 1 {
		preparer, ok := lease.(ColdRestoreTargetLease)
		if !ok {
			return result, migrationOwnershipError("restore target preparer unavailable")
		}
		target, readErr := e.Store.RestoreTarget(op.OperationID)
		if readErr == sql.ErrNoRows {
			target, err = preparer.PrepareTarget(ctx, op.OperationID, proof, guard)
		} else if readErr != nil {
			err = readErr
		} else {
			err = preparer.VerifyTarget(ctx, proof, target, guard)
		}
		if err != nil {
			return result, err
		}
		if err = guard(); err != nil {
			return result, err
		}
		if err = e.Store.PrepareRestoreTarget(op.OperationID, binding, target); err != nil {
			return result, err
		}
		result.Target = &target
		if mode >= 2 {
			if err = e.copyRestoreTarget(ctx, op.OperationID, binding, proof, target, lease, guard); err != nil {
				return result, err
			}
			result.Copied = true
		}
	}
	result.Operation, err = e.Store.PauseRestoreArtifacts(op.OperationID, binding)
	if err == nil {
		result.Artifacts = &proof
	}
	return result, err
}

func isNotFound(err error) bool {
	var pe *policy.Error
	return errors.As(err, &pe) && pe.Code == domain.CodeNotFound
}
