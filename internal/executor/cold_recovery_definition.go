package executor

import (
	"context"
	"database/sql"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdRecoveryDefinitionProvider interface {
	OpenRecoveryDefinition(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, store.RestoreRecoveryInputs, store.RestoreTargetReceipt, func() error) (ColdRecoveryDefinitionLease, error)
}
type ColdRecoveryDefinitionLease interface {
	CheckTarget(context.Context, int64, func() error) error
	ObserveAbsence(context.Context, func() error) (store.RecoveryAbsenceProof, error)
	Define(context.Context, store.RecoveryDefinitionIntent, func() error) (store.RecoveryDefinitionReceipt, error)
	Close() error
}

func (e *Executor) DefineColdRecoveryTarget(ctx context.Context, id string, p ColdRecoveryDefinitionProvider) (store.RecoveryDefinitionReceipt, error) {
	var out store.RecoveryDefinitionReceipt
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
	if prior, err := e.Store.RecoveryDefinition(id); err == nil {
		return prior, nil
	} else if err != sql.ErrNoRows {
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
	target, err := e.Store.RecoveryTarget(id)
	if err != nil {
		return out, err
	}
	if copied, err := e.Store.RecoveryCopyVerified(id); err != nil {
		return out, err
	} else if !copied {
		return out, migrationOwnershipError("recovery copy not verified")
	}
	if p == nil {
		return out, migrationOwnershipError("recovery definition disabled")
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
		return out, &policy.Error{Code: domain.CodeConflict, Message: "recovery worker live"}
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
			return migrationOwnershipError("recovery definition lease lost")
		}
		return e.Store.CheckRecoveryPlan(id, plan)
	}
	if err = guard(); err != nil {
		return out, err
	}
	lease, err := p.OpenRecoveryDefinition(ctx, plan, b, inputs, target, guard)
	if err != nil {
		return out, err
	}
	defer lease.Close()
	if err = lease.CheckTarget(ctx, 0, guard); err != nil {
		return out, err
	}
	intent, err := e.Store.RecoveryDefinitionIntent(id)
	if err == sql.ErrNoRows {
		absent, e2 := lease.ObserveAbsence(ctx, guard)
		if e2 != nil {
			return out, e2
		}
		intent = store.RecoveryDefinitionIntent{Schema: 1, PlanSHA256: store.RestoreRecoveryPlanSHA256(plan), InputsSHA256: store.RecoveryProofSHA256(inputs), TargetSHA256: store.RestoreTargetSHA256(target), Absence: absent}
		if err = guard(); err != nil {
			return out, err
		}
		if err = e.Store.PrepareRecoveryDefinitionIntent(id, plan, intent); err != nil {
			return out, err
		}
	} else if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	out, err = lease.Define(ctx, intent, guard)
	if err != nil {
		return store.RecoveryDefinitionReceipt{}, err
	}
	if e.FaultHold != nil {
		e.FaultHold("after_recovery_define")
	}
	if err = guard(); err != nil {
		return store.RecoveryDefinitionReceipt{}, err
	}
	if err = e.Store.RecordRecoveryDefinition(id, plan, out); err != nil {
		return store.RecoveryDefinitionReceipt{}, err
	}
	return out, nil
}
