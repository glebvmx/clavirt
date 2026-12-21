package executor

import (
	"context"
	"database/sql"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdRecoveryResolutionProvider interface {
	ResolveRecovery(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, string, *store.RestoreRecoveryInputs, *store.RestoreTargetReceipt, *store.RecoveryDefinitionIntent, func() error) (store.RecoveryResolutionProof, error)
}

func (e *Executor) ResolveColdRecovery(ctx context.Context, id, mode string, p ColdRecoveryResolutionProvider) (out store.RecoveryResolutionReceipt, err error) {
	if err = e.authorizeColdRestore(""); err != nil {
		return out, err
	}
	b, err := e.Store.RestoreBinding(id)
	if err != nil {
		return out, err
	}
	if err = e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
		return out, err
	}
	if prior, e2 := e.Store.RecoveryResolution(id); e2 == nil {
		if prior.Mode != mode {
			return out, migrationOwnershipError("recovery terminal direction differs")
		}
		return prior, nil
	} else if e2 != sql.ErrNoRows {
		return out, e2
	}
	if p == nil {
		return out, migrationOwnershipError("recovery resolver disabled")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	plan, err := e.Store.RestoreRecoveryPlan(id)
	if err != nil {
		return out, err
	}
	var input *store.RestoreRecoveryInputs
	if x, e2 := e.Store.RecoveryInputs(id); e2 == nil {
		input = &x
	} else if e2 != sql.ErrNoRows {
		return out, e2
	}
	var target *store.RestoreTargetReceipt
	if x, e2 := e.Store.RecoveryTarget(id); e2 == nil {
		target = &x
	} else if e2 != sql.ErrNoRows {
		return out, e2
	}
	var intent *store.RecoveryDefinitionIntent
	if x, e2 := e.Store.RecoveryDefinitionIntent(id); e2 == nil {
		intent = &x
	} else if e2 != sql.ErrNoRows {
		return out, e2
	}
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, live := e.liveOps[id]; live {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "recovery worker live"}
	}
	e.liveOps[id] = struct{}{}
	_, err = e.Store.BeginRecoveryResolution(id, plan, mode)
	if err != nil {
		delete(e.liveOps, id)
	}
	e.liveMu.Unlock()
	if err != nil {
		return out, err
	}
	defer e.endLive(id)
	defer func() {
		if err != nil {
			_, e2 := e.Store.BlockRecoveryResolution(id)
			if e2 != nil {
				err = errors.Join(err, e2)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
			return err
		}
		if !e.isLive(id) {
			return migrationOwnershipError("recovery resolver lease lost")
		}
		return e.Store.CheckRecoveryResolution(id, plan, mode)
	}
	if err = guard(); err != nil {
		return out, err
	}
	proof, err := p.ResolveRecovery(ctx, plan, b, mode, input, target, intent, guard)
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	return e.Store.CommitRecoveryResolution(id, plan, proof)
}
