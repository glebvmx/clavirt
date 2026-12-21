//go:build clavirt_break_glass

package executor

import (
	"context"
	"errors"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

// These entry points are used only by the native daemon's exclusive startup pass.
func (e *Executor) CollectEmergencyOS(vmID string, version int, token string, until time.Time) (domain.Operation, error) {
	return e.collectRetiredVM(vmID, version, token, until)
}

func (e *Executor) CollectEmergencyDATA(ctx context.Context, vmID, volumeID string, version int, until time.Time) error {
	return e.collectRetiredData(ctx, vmID, volumeID, version, until)
}

// RecordRetiredChildren changes the policy seal even when the effective
// forwarding rules are identical. Always use normal kernel reconciliation.
func (e *Executor) RecordRetiredChildren(ctx context.Context, r store.ChildRetirementReceipt, token string) (string, error) {
	backend, ok := e.ProjectNetwork.(interface{ ProjectPostgreSQLConfigured() bool })
	if !ok || !backend.ProjectPostgreSQLConfigured() || e.DenyHostMutate || !e.Store.ProjectScoped() {
		return "", errors.New("native managed PostgreSQL owner required")
	}
	unlock, err := e.ProjectNetwork.LockProjectNetwork(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	op, plan, found, err := e.Store.PrepareRetiredChildren(r, token)
	if err != nil {
		return "", err
	}
	if found {
		return op.OperationID, errors.New("retirement already journaled, reconcile original operation")
	}
	_, _, err = e.applyPreparedNetwork(ctx, op, plan, false)
	return op.OperationID, err
}
