package executor

import (
	"context"
	"database/sql"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// No staff-supplied proof/endpoint or archive access needed for safe resolution.
// Native implementation may restore the saved inactive definition on abort;
// it has no power/volume-write/delete capability.
type ColdRestoreResolutionProvider interface {
	Resolve(context.Context, store.RestoreBinding, string, *store.RestoreTargetReceipt, *store.RestoreDefinitionIntent, func() error) (store.RestoreResolutionProof, error)
}

func (e *Executor) CompleteColdRestore(ctx context.Context, id string) (store.RestoreResolutionReceipt, error) {
	return e.resolveColdRestore(ctx, id, store.RestoreComplete)
}
func (e *Executor) AbortColdRestore(ctx context.Context, id string) (store.RestoreResolutionReceipt, error) {
	return e.resolveColdRestore(ctx, id, store.RestoreAbort)
}
func (e *Executor) resolveColdRestore(ctx context.Context, id, mode string) (out store.RestoreResolutionReceipt, err error) {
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
	if prior, readErr := e.Store.RestoreResolution(id); readErr == nil {
		if prior.Mode != mode {
			return out, migrationOwnershipError("restore already resolved in another direction")
		}
		return prior, nil
	} else if readErr != sql.ErrNoRows {
		return out, readErr
	}
	provider := e.ColdRestoreResolver
	if provider == nil {
		return out, migrationOwnershipError("restore resolution explicitly disabled")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	e.liveMu.Lock()
	if _, live := e.liveOps[id]; live {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "restore executor still live"}
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[id] = struct{}{}
	_, err = e.Store.BeginRestoreResolution(id, b, mode)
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
			_, blockErr := e.Store.BlockColdRestore(id)
			err = errors.Join(err, blockErr)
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
			return migrationOwnershipError("restore resolution owner missing")
		}
		return e.Store.CheckRestoreResolutionClaim(id, b, mode)
	}
	var target *store.RestoreTargetReceipt
	if r, readErr := e.Store.RestoreTarget(id); readErr == nil {
		target = &r
	} else if readErr != sql.ErrNoRows {
		return out, readErr
	}
	var intent *store.RestoreDefinitionIntent
	if i, readErr := e.Store.RestoreDefinitionIntent(id); readErr == nil {
		intent = &i
	} else if readErr != sql.ErrNoRows {
		return out, readErr
	}
	if err = guard(); err != nil {
		return out, err
	}
	proof, err := provider.Resolve(ctx, b, mode, target, intent, guard)
	if err != nil {
		return out, err
	}
	if err = proof.Validate(b, target, intent); err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	return e.Store.CommitRestoreResolution(id, b, proof)
}
