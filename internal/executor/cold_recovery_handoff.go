package executor

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// Read-only, source-local native producer; not an IO or power grant.
type ColdRecoverySourceSealer interface {
	ObserveRecoverySource(context.Context, store.RestoreRecoveryPlan, store.RestoreBinding, func() error) (host, metadata string, native json.RawMessage, err error)
}

func (e *Executor) SealColdRecoverySource(ctx context.Context, id string) (store.RecoverySourceHandoff, error) {
	var out store.RecoverySourceHandoff
	b, err := e.Store.RestoreBinding(id)
	if err != nil {
		return out, err
	}
	authorize := func() error {
		if err := e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
			return err
		}
		if _, ok := e.AllowRecoverySourceHandoffUUID[b.CurrentOwner.SourceVM.LibvirtUUID]; !ok {
			return &policy.Error{Code: domain.CodePolicyDeny, Message: "source handoff grant absent"}
		}
		return nil
	}
	if err = authorize(); err != nil {
		return out, err
	}
	plan, err := e.Store.RestoreRecoveryPlan(id)
	if err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = e.Store.CheckRecoveryPlan(id, plan); err != nil {
		return out, err
	}
	if prior, err := e.Store.RecoverySourceHandoff(id); err == nil {
		return prior, nil
	} else if err != sql.ErrNoRows {
		return out, err
	}
	if e.ColdRecoverySourceSealer == nil {
		return out, migrationOwnershipError("source handoff native sealer absent")
	}
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, ok := e.liveOps[id]; ok {
		e.liveMu.Unlock()
		return out, migrationOwnershipError("recovery source sealer already live")
	}
	e.liveOps[id] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(id)
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := authorize(); err != nil {
			return err
		}
		if !e.isLive(id) {
			return migrationOwnershipError("source handoff lease lost")
		}
		return e.Store.CheckRecoveryPlan(id, plan)
	}
	if err = guard(); err != nil {
		return out, err
	}
	host, meta, raw, err := e.ColdRecoverySourceSealer.ObserveRecoverySource(ctx, plan, b, guard)
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	return e.Store.SealRecoverySource(id, plan, host, meta, raw)
}
