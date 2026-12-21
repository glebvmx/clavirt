package executor

import (
	"context"
	"database/sql"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdRestoreDefinitionProvider interface {
	RestoreDefinitionEnabled() bool
	OpenDefinition(context.Context, store.RestoreBinding, store.RestoreArtifactReceipt, store.RestoreTargetReceipt, func() error) (ColdRestoreDefinitionLease, error)
}
type ColdRestoreDefinitionLease interface {
	VerifyInputs(context.Context, func() error) error
	OriginalSnapshot(context.Context, func() error) (store.RestoreDefinitionIntent, error)
	Define(context.Context, store.RestoreDefinitionIntent, func() error) (store.RestoreDefinitionReceipt, error)
	Close() error
}
type ColdRestoreDefinitionResult struct {
	Operation  domain.Operation                `json:"operation"`
	Definition *store.RestoreDefinitionReceipt `json:"definition,omitempty"`
}

// Explicit execution/resume by the admitted operation ID. No new admission,
// implicit ownership completion, fence release or start capability.
func (e *Executor) DefinePreparedColdRestore(ctx context.Context, id string) (result ColdRestoreDefinitionResult, err error) {
	provider, ok := e.ColdRestoreArtifacts.(ColdRestoreDefinitionProvider)
	if !ok || !provider.RestoreDefinitionEnabled() {
		return result, migrationOwnershipError("restore definition explicitly disabled")
	}
	if err = e.authorizeColdRestore(""); err != nil {
		return result, err
	}
	b, err := e.Store.RestoreBinding(id)
	if err != nil {
		return result, err
	}
	if err = e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
		return result, err
	}
	a, err := e.Store.RestoreArtifacts(id)
	if err != nil {
		return result, err
	}
	target, err := e.Store.RestoreTarget(id)
	if err != nil {
		return result, err
	}
	copied, err := e.Store.RestoreCopyVerified(id)
	if err != nil {
		return result, err
	}
	if !copied {
		return result, migrationOwnershipError("restore definition requires verified copy")
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	e.liveMu.Lock()
	if _, live := e.liveOps[id]; live {
		e.liveMu.Unlock()
		return result, &policy.Error{Code: domain.CodeConflict, Message: "restore executor still live"}
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[id] = struct{}{}
	result.Operation, err = e.Store.ResumeColdRestore(id, b)
	if err != nil {
		delete(e.liveOps, id)
	}
	e.liveMu.Unlock()
	if err != nil {
		return result, err
	}
	defer e.endLive(id)
	defer func() {
		if err != nil {
			op, blockErr := e.Store.BlockColdRestore(id)
			if blockErr != nil {
				err = errors.Join(err, blockErr)
			} else {
				result.Operation = op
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
			return migrationOwnershipError("restore live owner missing")
		}
		return e.Store.CheckRestoreClaim(id, b)
	}
	if err = guard(); err != nil {
		return result, err
	}
	lease, err := provider.OpenDefinition(ctx, b, a, target, guard)
	if err != nil {
		return result, err
	}
	if lease == nil {
		return result, migrationOwnershipError("restore definition lease missing")
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	if err = lease.VerifyInputs(ctx, guard); err != nil {
		return result, err
	}
	intent, readErr := e.Store.RestoreDefinitionIntent(id)
	if readErr == sql.ErrNoRows {
		intent, err = lease.OriginalSnapshot(ctx, guard)
		if err != nil {
			return result, err
		}
		if err = guard(); err != nil {
			return result, err
		}
		if err = e.Store.PrepareRestoreDefinitionIntent(id, b, intent); err != nil {
			return result, err
		}
	} else if readErr != nil {
		return result, readErr
	}
	if err = guard(); err != nil {
		return result, err
	}
	proof, err := lease.Define(ctx, intent, guard)
	if err != nil {
		return result, err
	}
	if err = guard(); err != nil {
		return result, err
	}
	if err = e.Store.RecordRestoreDefinition(id, b, proof); err != nil {
		return result, err
	}
	result.Definition = &proof
	result.Operation, err = e.Store.PauseRestoreArtifacts(id, b)
	return result, err
}
