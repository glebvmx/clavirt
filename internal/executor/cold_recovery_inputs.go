package executor

import (
	"context"
	"database/sql"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// Explicit read-only native verifier, with no definition or power capability.
type ColdRecoveryInputProvider interface {
	VerifyRecoveryInputs(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, func() error) (store.RestoreRecoveryInputs, error)
}

// No HTTP/runtime admission here. A successful verification retains BLOCKED and
// its source fence. Ordinary replay is journal-only; explicit reverify opens IO.
func (e *Executor) PrepareColdRecoveryInputs(ctx context.Context, id string, p ColdRecoveryInputProvider, reverify bool) (store.RestoreRecoveryInputs, error) {
	var out store.RestoreRecoveryInputs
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
	if !reverify {
		if prior, err := e.Store.RecoveryInputs(id); err == nil {
			return prior, nil
		} else if err != sql.ErrNoRows {
			return out, err
		}
	}
	if p == nil {
		return out, migrationOwnershipError("recovery input verifier absent")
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
		return out, &policy.Error{Code: domain.CodeConflict, Message: "recovery verifier is live"}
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
			return migrationOwnershipError("recovery verification lease lost")
		}
		return e.Store.CheckRecoveryPlan(id, plan)
	}
	if err = guard(); err != nil {
		return out, err
	}
	out, err = p.VerifyRecoveryInputs(ctx, plan, b, guard)
	if err != nil {
		return store.RestoreRecoveryInputs{}, err
	}
	if err = guard(); err != nil {
		return store.RestoreRecoveryInputs{}, err
	}
	if err = e.Store.PrepareRecoveryInputs(id, plan, out); err != nil {
		return store.RestoreRecoveryInputs{}, err
	}
	return out, nil
}
