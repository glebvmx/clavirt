package executor

import (
	"context"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

type projectPortRecoveryBackend interface {
	LockProjectNetwork(context.Context) (func(), error)
	RecoveryProjectPort(context.Context, domain.VmRecord, int, int) (securitygroup.LinkSnapshot, error)
	RecoveryProjectBootID(context.Context) (string, error)
	RecoveryProjectCold(context.Context, domain.VmRecord, string) (store.ProjectPortColdProof, error)
	SetRecoveryProjectPort(context.Context, domain.VmRecord, int, int, securitygroup.LinkSnapshot, bool, func() error) error
}

// ExecuteProjectPortRecovery opens one explicitly identified closed managed
// port. Replay never dispatches a second live device update.
func (e *Executor) ExecuteProjectPortRecovery(ctx context.Context, req store.ProjectPortRecoveryRequest, mode string) (out domain.Operation, err error) {
	backend, ok := e.ProjectNetwork.(projectPortRecoveryBackend)
	if !ok || e.Store == nil || !e.Store.ProjectScoped() || e.DenyHostMutate {
		return out, &policy.Error{Code: domain.CodePolicyDeny, Message: "private project port recovery backend required"}
	}
	if mode != "" && mode != "observe" && mode != "undispatched" && mode != "cold" {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "invalid project port reconciliation mode"}
	}
	unlock, err := backend.LockProjectNetwork(ctx)
	if err != nil {
		return out, err
	}
	defer unlock()
	prior, lookup := e.Store.GetOperationByClientToken(req.Token)
	var before securitygroup.LinkSnapshot
	var bootID string
	if lookup != nil {
		if !isNotFound(lookup) || mode != "" {
			return out, lookup
		}
		if err = e.Store.CheckProjectNetworkIdle(); err != nil {
			return out, err
		}
		vm, getErr := e.Store.GetVM(req.VMID)
		if getErr != nil {
			return out, getErr
		}
		if vm.Version != req.Version || vm.LibvirtUUID != req.UUID {
			return out, &policy.Error{Code: domain.CodeOCC, Message: "project port VM identity or version differs"}
		}
		before, err = backend.RecoveryProjectPort(ctx, vm, req.SubnetVersion, req.VPCVersion)
		if err != nil {
			return out, err
		}
		bootID, err = backend.RecoveryProjectBootID(ctx)
		if err != nil {
			return out, err
		}
	}
	out, plan, reused, err := e.Store.PrepareProjectPortRecovery(req, before, bootID)
	if err != nil {
		return out, err
	}
	if reused {
		if lookup != nil || prior.OperationID != out.OperationID {
			return out, &policy.Error{Code: domain.CodeConflict, Message: "project port original intent changed"}
		}
		if out.Status == domain.OpSucceeded || out.Status == domain.OpResolved {
			return out, nil
		}
		if mode == "" {
			return idempotentReplay(out, "project port recovery")
		}
		if mode == "undispatched" {
			bootID, err := backend.RecoveryProjectBootID(ctx)
			if err != nil || bootID != plan.BootID {
				return out, &policy.Error{Code: domain.CodeUnknownState, Message: "changed host boot requires cold project port reconciliation"}
			}
			return e.Store.ResolveUndispatchedProjectPortRecovery(out.OperationID, bootID)
		}
		if mode == "cold" {
			proof, err := backend.RecoveryProjectCold(ctx, plan.VM, plan.Before.Binding.Device)
			if err != nil {
				return out, err
			}
			return e.Store.ResolveColdProjectPortRecovery(out.OperationID, proof)
		}
		bootID, err := backend.RecoveryProjectBootID(ctx)
		if err != nil || bootID != plan.BootID {
			return out, &policy.Error{Code: domain.CodeUnknownState, Message: "host boot differs from acknowledged project port intent"}
		}
		current, err := backend.RecoveryProjectPort(ctx, plan.VM, req.SubnetVersion, req.VPCVersion)
		if err != nil {
			return out, err
		}
		return e.Store.FinishProjectPortRecovery(out.OperationID, current)
	}
	if mode != "" {
		return out, &policy.Error{Code: domain.CodeConflict, Message: "reconciliation requires the original intent"}
	}
	e.beginLive(out.OperationID)
	defer e.endLive(out.OperationID)
	defer func() {
		if err != nil {
			blocked, blockErr := e.Store.BlockProjectPortRecovery(out.OperationID)
			if blockErr == nil {
				out = blocked
			} else {
				err = errors.Join(err, blockErr)
			}
		}
	}()
	plan, err = e.Store.BeginProjectPortRecovery(out.OperationID)
	if err != nil {
		return out, err
	}
	bootID, err = backend.RecoveryProjectBootID(ctx)
	if err != nil || bootID != plan.BootID {
		return out, &policy.Error{Code: domain.CodeUnknownState, Message: "host boot differs from original project port intent"}
	}
	if err = backend.SetRecoveryProjectPort(ctx, plan.VM, req.SubnetVersion, req.VPCVersion, plan.Before, req.Action == "disconnect", func() error {
		return e.Store.AckProjectPortRecovery(out.OperationID)
	}); err != nil {
		return out, err
	}
	current, err := backend.RecoveryProjectPort(ctx, plan.VM, req.SubnetVersion, req.VPCVersion)
	if err != nil {
		return out, err
	}
	return e.Store.FinishProjectPortRecovery(out.OperationID, current)
}
