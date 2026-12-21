package executor

import (
	"context"
	"database/sql"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdRecoveryRetainedTargetProvider interface {
	ObserveRetainedTarget(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, store.RecoverySourceHandoff, func() error) (store.RecoveryRetainedTargetIntent, error)
	RetireRetainedTarget(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, store.RecoverySourceHandoff, store.RecoveryRetainedTargetIntent, func() error) (store.RecoveryRetainedTargetResult, error)
}

// Registration only, no file deletion/power/old-owner promotion. Original XML is
// durable BEFORE the bounded native effect; unknown outcomes retain the fence.
func (e *Executor) RetireColdRecoveryTarget(ctx context.Context, id string) (out store.RecoveryRetainedTargetResult, err error) {
	b, err := e.Store.RestoreBinding(id)
	if err != nil {
		return out, err
	}
	authorize := func() error {
		if err := e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
			return err
		}
		if _, ok := e.AllowRecoveryRetainedTargetUUID[b.CurrentOwner.SourceVM.LibvirtUUID]; !ok || e.ColdRecoveryRetainedOperationID != id {
			return &policy.Error{Code: domain.CodePolicyDeny, Message: "retained target registration grant absent"}
		}
		return nil
	}
	if err = authorize(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	p, err := e.Store.RestoreRecoveryPlan(id)
	if err != nil {
		return out, err
	}
	h, err := e.Store.RecoverySourceHandoff(id)
	if err != nil {
		return out, err
	}
	if prior, e2 := e.Store.RecoveryRetainedTargetResult(id); e2 == nil {
		return prior, nil
	} else if e2 != sql.ErrNoRows {
		return out, e2
	}
	provider := e.ColdRecoveryRetainedTarget
	if provider == nil {
		return out, migrationOwnershipError("retained target native provider absent")
	}
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, ok := e.liveOps[id]; ok {
		e.liveMu.Unlock()
		return out, migrationOwnershipError("retained target worker already live")
	}
	e.liveOps[id] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(id)
	started := false
	defer func() {
		if err != nil && started {
			if block := e.Store.BlockRecoveryRetainedTarget(id); block != nil {
				err = errors.Join(err, block)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := authorize(); err != nil {
			return err
		}
		if !e.isLive(id) {
			return migrationOwnershipError("retained target lease lost")
		}
		if started {
			return e.Store.CheckRecoveryRetainedTarget(id, p)
		}
		return e.Store.CheckRecoveryPlan(id, p)
	}
	intent, e2 := e.Store.RecoveryRetainedTargetIntent(id)
	if e2 == sql.ErrNoRows {
		if err = guard(); err != nil {
			return out, err
		}
		intent, err = provider.ObserveRetainedTarget(ctx, p, b, h, guard)
		if err != nil {
			return out, err
		}
		if err = guard(); err != nil {
			return out, err
		}
	} else if e2 != nil {
		return out, e2
	}
	if err = e.Store.BeginRecoveryRetainedTarget(id, p, intent); err != nil {
		return out, err
	}
	started = true
	if err = guard(); err != nil {
		return out, err
	}
	out, err = provider.RetireRetainedTarget(ctx, p, b, h, intent, guard)
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	if err = e.Store.CommitRecoveryRetainedTarget(id, p, out); err != nil {
		return out, err
	}
	started = false
	return out, nil
}
