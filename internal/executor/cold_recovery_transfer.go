package executor

import (
	"context"
	"math"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdRecoveryTransferProvider interface {
	OpenRecoveryTransfer(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, store.RestoreRecoveryInputs, store.RestoreTargetReceipt, func() error) (ColdRecoveryTransferLease, error)
}
type ColdRecoveryTransferLease interface {
	CheckTarget(context.Context, int64, func() error) error
	Upload(context.Context, store.RestoreTargetFile, func() error) error
	Verify(context.Context, store.RestoreTargetFile, func() error) error
	Close() error
}

// Explicit execution only. Durable per-name intent before exclusive native
// create; any attempted name is verification-only on resume, never overwritten.
func (e *Executor) UploadColdRecoveryTarget(ctx context.Context, id string, p ColdRecoveryTransferProvider, reverify bool) error {
	if err := e.authorizeColdRestore(""); err != nil {
		return err
	}
	b, err := e.Store.RestoreBinding(id)
	if err != nil {
		return err
	}
	if err = e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
		return err
	}
	plan, err := e.Store.RestoreRecoveryPlan(id)
	if err != nil {
		return err
	}
	inputs, err := e.Store.RecoveryInputs(id)
	if err != nil {
		return err
	}
	target, err := e.Store.RecoveryTarget(id)
	if err != nil {
		return err
	}
	if done, err := e.Store.RecoveryCopyVerified(id); err != nil {
		return err
	} else if done && !reverify {
		return nil
	}
	if p == nil {
		return migrationOwnershipError("recovery native transfer unavailable")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, live := e.liveOps[id]; live {
		e.liveMu.Unlock()
		return &policy.Error{Code: domain.CodeConflict, Message: "recovery worker live"}
	}
	e.liveOps[id] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(id)
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
			return err
		}
		if !e.isLive(id) {
			return migrationOwnershipError("recovery live lease lost")
		}
		return e.Store.CheckRecoveryPlan(id, plan)
	}
	if err = guard(); err != nil {
		return err
	}
	lease, err := p.OpenRecoveryTransfer(ctx, plan, b, inputs, target, guard)
	if err != nil {
		return err
	}
	defer lease.Close()
	var needed int64
	for _, f := range target.Files {
		progress, e2 := e.Store.RecoveryUpload(id, f.WorkPath)
		if e2 != nil {
			return e2
		}
		if !progress.Started {
			if f.Bytes > math.MaxInt64-needed {
				return migrationOwnershipError("recovery target capacity overflow")
			}
			needed += f.Bytes
		}
	}
	if err = lease.CheckTarget(ctx, needed, guard); err != nil {
		return err
	}
	for _, f := range target.Files {
		if err = guard(); err != nil {
			return err
		}
		progress, e2 := e.Store.RecoveryUpload(id, f.WorkPath)
		if e2 != nil {
			return e2
		}
		if progress.Started {
			if err = lease.Verify(ctx, f, guard); err != nil {
				return err
			}
		} else {
			fresh, e2 := e.Store.BeginRecoveryUpload(id, plan, f.WorkPath)
			if e2 != nil {
				return e2
			}
			if !fresh {
				return migrationOwnershipError("recovery upload already attempted")
			}
			if err = guard(); err != nil {
				return err
			}
			if err = lease.Upload(ctx, f, guard); err != nil {
				return err
			}
		}
		if err = guard(); err != nil {
			return err
		}
		if err = e.Store.RecordRecoveryUploadVerified(id, plan, f.WorkPath); err != nil {
			return err
		}
	}
	if err = lease.CheckTarget(ctx, 0, guard); err != nil {
		return err
	}
	for _, f := range target.Files {
		if err = guard(); err != nil {
			return err
		}
		if err = lease.Verify(ctx, f, guard); err != nil {
			return err
		}
	}
	if err = guard(); err != nil {
		return err
	}
	return e.Store.RecordRecoveryCopyVerified(id, plan)
}
