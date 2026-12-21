package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

// Additional trusted native controls. Proofs are collected by the configured
// provider, never accepted from HTTP or inferred from a worker return code.
type LiveMigrationControlRuntime interface {
	OwnerGuard() error
	ControlProfile() json.RawMessage
	SourceJobActive(context.Context, domain.VmRecord, store.LiveMigrationBinding, store.LiveMigrationDispatch) (bool, error)
	Abort(context.Context, domain.VmRecord, store.LiveMigrationBinding, store.LiveMigrationDispatch, store.LiveMigrationAbortDispatch, func() error) error
	ObserveOutcome(context.Context, domain.VmRecord, store.LiveMigrationBinding, store.LiveMigrationDispatch) (store.LiveMigrationOutcomeProof, error)
}

func (e *Executor) liveControl(id string) (domain.Operation, store.LiveMigrationBinding, store.LiveMigrationDispatch, LiveMigrationControlRuntime, error) {
	var b store.LiveMigrationBinding
	var d store.LiveMigrationDispatch
	if e == nil || e.Store == nil {
		return domain.Operation{}, b, d, nil, fmt.Errorf("live journal unavailable")
	}
	op, err := e.Store.GetOperation(id)
	if err != nil {
		return op, b, d, nil, err
	}
	if op.OpType != domain.OpLiveMigrate {
		return op, b, d, nil, liveMigrationError(domain.CodeUsage, "original live operation required")
	}
	b, err = e.Store.LiveMigrationBinding(id)
	if err != nil {
		return op, b, d, nil, err
	}
	if _, ok := e.AllowLiveMigrateUUID[b.LibvirtUUID]; !ok {
		return op, b, d, nil, liveMigrationError(domain.CodePolicyDeny, "live UUID not granted")
	}
	d, err = e.Store.LiveMigrationDispatch(id)
	if err != nil {
		return op, b, d, nil, err
	}
	if e.LiveMigration == nil || e.LiveMigration.Runtime == nil {
		return op, b, d, nil, liveMigrationError(domain.CodePolicyDeny, "native live control unavailable")
	}
	runtime, ok := e.LiveMigration.Runtime.(LiveMigrationControlRuntime)
	if !ok {
		return op, b, d, nil, liveMigrationError(domain.CodePolicyDeny, "native live control unavailable")
	}
	if err = runtime.OwnerGuard(); err != nil {
		return op, b, d, nil, err
	}
	return op, b, d, runtime, nil
}
func (e *Executor) CancelLiveMigration(ctx context.Context, id, key string) (domain.Operation, error) {
	op, b, d, runtime, err := e.liveControl(id)
	if err != nil {
		return op, err
	}
	if op.Status != domain.OpBlocked {
		return op, nil
	}
	if _, err = e.Store.RequestLiveMigrationCancel(id, b, key); err != nil {
		return op, err
	}
	// A cancellation intent wins against a worker still before its final guard.
	// If that guard already passed, observe the original source job and issue at
	// most one AbortJob; a missing job is never cancellation-complete evidence.
	controlCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	for {
		vm, readErr := e.Store.GetVM(b.VmID)
		if readErr != nil {
			return op, readErr
		}
		active, readErr := runtime.SourceJobActive(controlCtx, vm, b, d)
		if readErr != nil {
			return op, liveMigrationError(domain.CodeUnknownState, "original source job unavailable; cancellation remains requested")
		}
		if active {
			actor := "cancel:" + id
			e.liveMu.Lock()
			if e.liveOps == nil {
				e.liveOps = map[string]struct{}{}
			}
			if _, running := e.liveOps[actor]; running {
				e.liveMu.Unlock()
				return op, nil
			}
			receipt, fresh, reserveErr := e.Store.ReserveLiveMigrationAbort(id, b, runtime.ControlProfile())
			if reserveErr == nil && fresh {
				e.liveOps[actor] = struct{}{}
			}
			e.liveMu.Unlock()
			if reserveErr != nil {
				return op, reserveErr
			}
			if !fresh {
				return op, nil
			}
			defer e.endLive(actor)
			guard := func() error {
				if err := controlCtx.Err(); err != nil {
					return err
				}
				return runtime.OwnerGuard()
			}
			callErr := runtime.Abort(controlCtx, vm, b, d, receipt, guard)
			outcome := "rpc_returned"
			if callErr != nil || controlCtx.Err() != nil {
				outcome = "worker_failed_or_timed_out"
			}
			if err = e.Store.RecordLiveMigrationAbortExit(id, b, outcome); err != nil {
				return op, err
			}
			op, err = e.Store.GetOperation(id)
			if err != nil {
				return op, err
			}
			if callErr != nil {
				return op, liveMigrationError(domain.CodeUnknownState, "abort worker ended; reconcile original attempt, no retry")
			}
			return op, nil // AbortJob acknowledgement is not a terminal outcome.
		}
		if !e.isLive(id) {
			return op, nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-controlCtx.Done():
			timer.Stop()
			return op, liveMigrationError(domain.CodeUnknownState, "cancellation requested; original job outcome pending")
		case <-timer.C:
		}
	}
}
func (e *Executor) ReconcileLiveMigration(ctx context.Context, id string) (domain.Operation, error) {
	op, b, d, runtime, err := e.liveControl(id)
	if err != nil {
		return op, err
	}
	if op.Status != domain.OpBlocked {
		return op, nil
	}
	actor := "cancel:" + id
	// Registration and final resolution share the existing liveness mutex, as
	// admission does. No cancel worker can be launched after a terminal commit.
	e.liveMu.Lock()
	_, migrationRunning := e.liveOps[id]
	_, abortRunning := e.liveOps[actor]
	if migrationRunning || abortRunning {
		e.liveMu.Unlock()
		return op, liveMigrationError(domain.CodeConflict, "original local live actor still running")
	}
	if err = runtime.OwnerGuard(); err != nil {
		e.liveMu.Unlock()
		return op, err
	}
	_, found, err := e.Store.LiveMigrationWorkerExit(id, b)
	if err == nil && !found {
		_, err = e.Store.RecordLiveMigrationWorkerExit(id, b, "worker_failed_or_timed_out")
	}
	if err == nil {
		_, hasAbort, readErr := e.Store.LiveMigrationAbortDispatch(id, b)
		err = readErr
		if err == nil && hasAbort {
			stopped, readErr := e.Store.LiveMigrationAbortExitRecorded(id, b)
			err = readErr
			if err == nil && !stopped {
				err = e.Store.RecordLiveMigrationAbortExit(id, b, "worker_failed_or_timed_out")
			}
		}
	}
	e.liveMu.Unlock()
	if err != nil {
		return op, err
	}
	vm, err := e.Store.GetVM(b.VmID)
	if err != nil {
		return op, err
	}
	observeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	proof, err := runtime.ObserveOutcome(observeCtx, vm, b, d)
	if err != nil {
		return op, liveMigrationError(domain.CodeUnknownState, "native/guest outcome unqualified; original fence retained")
	}
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	if _, running := e.liveOps[id]; running {
		return op, liveMigrationError(domain.CodeConflict, "live migration actor changed")
	}
	if _, running := e.liveOps[actor]; running {
		return op, liveMigrationError(domain.CodeConflict, "live abort actor changed")
	}
	if err = runtime.OwnerGuard(); err != nil {
		return op, err
	}
	proof.ActorStopped = true
	if _, err = e.Store.ResolveLiveMigration(id, b, proof); err != nil {
		return op, err
	}
	return e.Store.GetOperation(id)
}
