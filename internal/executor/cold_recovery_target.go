package executor

import (
	"context"
	"database/sql"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdRecoveryTargetProvider interface {
	PrepareRecoveryTarget(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, store.RestoreRecoveryInputs, func() error) (store.RestoreTargetReceipt, error)
	VerifyRecoveryTarget(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, store.RestoreRecoveryInputs, store.RestoreTargetReceipt, func() error) error
}

// Private file-only candidates. No upload/define or owner/version mutation.
func (e *Executor) PrepareColdRecoveryTarget(ctx context.Context, id string, p ColdRecoveryTargetProvider, reverify bool) (store.RestoreTargetReceipt, error) {
	var out store.RestoreTargetReceipt
	if err := e.authorizeColdRestore(""); err != nil {
		return out, err
	}
	b, err := e.Store.RestoreBinding(id)
	if err != nil {
		return out, err
	}
	if err = e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
		return out, err
	}
	plan, err := e.Store.RestoreRecoveryPlan(id)
	if err != nil {
		return out, err
	}
	inputs, err := e.Store.RecoveryInputs(id)
	if err != nil {
		return out, err
	}
	prior, readErr := e.Store.RecoveryTarget(id)
	if readErr == nil && !reverify {
		return prior, nil
	}
	if readErr != nil && readErr != sql.ErrNoRows {
		return out, readErr
	}
	if p == nil {
		return out, migrationOwnershipError("recovery target provider absent")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, live := e.liveOps[id]; live {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "recovery worker is live"}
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
			return migrationOwnershipError("recovery lease lost")
		}
		return e.Store.CheckRecoveryPlan(id, plan)
	}
	if err = guard(); err != nil {
		return out, err
	}
	if readErr == nil {
		if err = p.VerifyRecoveryTarget(ctx, plan, b, inputs, prior, guard); err != nil {
			return out, err
		}
		if err = guard(); err != nil {
			return out, err
		}
		return prior, nil
	}
	out, err = p.PrepareRecoveryTarget(ctx, plan, b, inputs, guard)
	if err != nil {
		return store.RestoreTargetReceipt{}, err
	}
	if err = guard(); err != nil {
		return store.RestoreTargetReceipt{}, err
	}
	if err = e.Store.PrepareRecoveryTarget(id, plan, out); err != nil {
		return store.RestoreTargetReceipt{}, err
	}
	return out, nil
}
