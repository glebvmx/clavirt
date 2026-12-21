package executor

import (
	"context"
	"errors"
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

type SecurityGroupLinkReader interface {
	LinkSnapshot(context.Context, domain.VmRecord) (securitygroup.LinkSnapshot, error)
}

// Runtime owns its private profile and reviewed self executable. Dispatch is
// available only inside the inherited policy lease, never supplied by HTTP.
// Commit runs after post-effect policy/guard checks, still under that lease.
type SecurityGroupLinkRuntime interface {
	WithPolicy(context.Context, *securitygroup.Plan, func() error, func(func(context.Context, string) error) error, func() error) error
}

func (e *Executor) securityGroupLinkScope(r securitygroup.LinkRequest) (string, error) {
	if err := r.Validate(); err != nil {
		return "", &policy.Error{Code: domain.CodeUsage, Message: err.Error()}
	}
	if e == nil || e.Store == nil || !e.DenyHostMutate || e.SecurityGroupScope == nil {
		return "", denyHostMutateErr()
	}
	p := e.SecurityGroupScope
	if p.Schema != 2 || p.Journal != e.Store.Path() || e.ImportSource == nil || e.ImportSource.NodeID != p.NodeID {
		return "", denyHostMutateErr()
	}
	digest, err := p.Digest()
	if err != nil {
		return "", denyHostMutateErr()
	}
	allowed := false
	for _, id := range p.PortVMIDs {
		if id == r.VMID {
			allowed = true
		}
	}
	if !allowed {
		return "", denyHostMutateErr()
	}
	receipt, err := e.Store.IPReservation(r.VMID)
	if err != nil {
		return "", err
	}
	found := false
	for _, g := range p.Grants {
		if receipt != nil && receipt.Grant == g && g.VMID == r.VMID {
			found = true
		}
	}
	if !found {
		return "", &policy.Error{Code: domain.CodeOwnership, Message: "native port needs exact committed IP reservation"}
	}
	return digest, nil
}

// ExecuteSecurityGroupLink is logical API -> executor -> original journal ->
// native worker. Recovery observes only; it never issues a second native RPC.
func (e *Executor) ExecuteSecurityGroupLink(ctx context.Context, r securitygroup.LinkRequest, mode string) (out domain.Operation, err error) {
	scope, err := e.securityGroupLinkScope(r)
	if err != nil {
		return out, err
	}
	if mode != "" && mode != "complete" && mode != "abort" && mode != "undispatched" && mode != "cold-contain" && mode != "cold-complete" {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "invalid native port reconciliation"}
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if mode == "cold-contain" || mode == "cold-complete" {
		return e.executeSecurityGroupLinkCold(ctx, r, mode, scope)
	}
	var plan store.SecurityGroupLinkPlan
	prior, lookup := e.Store.GetOperationByClientToken(r.Token)
	fresh := false
	reader, readerOK := e.SecurityGroupPorts.(SecurityGroupLinkReader)
	if lookup == nil {
		out, plan, _, err = e.Store.PrepareSecurityGroupLink(r, *e.SecurityGroupScope, securitygroup.LinkSnapshot{})
	} else {
		var pe *policy.Error
		if !errors.As(lookup, &pe) || pe.Code != domain.CodeNotFound {
			return out, lookup
		}
		if mode != "" {
			return out, lookup
		}
		if !readerOK || e.SecurityGroupLinks == nil {
			return out, denyHostMutateErr()
		}
		vm, getErr := e.Store.GetVM(r.VMID)
		if getErr != nil {
			return out, getErr
		}
		if vm.Version != r.Version {
			return out, &policy.Error{Code: domain.CodeOCC, Message: "native port VM version differs"}
		}
		before, readErr := reader.LinkSnapshot(ctx, vm)
		if readErr != nil {
			return out, readErr
		}
		var reused bool
		out, plan, reused, err = e.Store.PrepareSecurityGroupLink(r, *e.SecurityGroupScope, before)
		fresh = !reused // another connection may have won after the read
	}
	if err != nil {
		return out, err
	}
	if plan.ScopeSHA256 != scope {
		return out, &policy.Error{Code: domain.CodeOwnership, Message: "original native port scope differs"}
	}
	if out.Status == domain.OpSucceeded || out.Status == domain.OpResolved {
		if out.Status == domain.OpSucceeded && (mode == "abort" || mode == "undispatched") || out.Status == domain.OpResolved && mode == "complete" {
			return out, &policy.Error{Code: domain.CodeConflict, Message: "native port intent terminal in another direction"}
		}
		return out, nil
	}
	if !fresh && mode == "" {
		return out, &policy.Error{Code: domain.CodeConflict, Message: "native port intent exists; reconcile original without retry"}
	}
	if lookup == nil && prior.OperationID != out.OperationID {
		return out, &policy.Error{Code: domain.CodeOwnership, Message: "native port original intent differs"}
	}
	if mode == "undispatched" {
		// This SQLite CAS competes with BeginRPC: any already-spawned child can
		// no longer cross prepared->calling after this terminal commit. No host IO.
		return e.Store.FinishSecurityGroupLink(out.OperationID, "undispatched", securitygroup.LinkSnapshot{})
	}
	if mode != "" {
		if err = e.Store.CheckSecurityGroupLinkWitness(out.OperationID); err != nil {
			return out, err
		}
	}
	if !readerOK || e.SecurityGroupLinks == nil {
		return out, denyHostMutateErr()
	}
	id := out.OperationID
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, busy := e.liveOps[id]; busy {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "original native port worker active"}
	}
	e.liveOps[id] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(id)
	defer func() {
		if err != nil {
			if blocked, bErr := e.Store.BlockSecurityGroupLink(id); bErr == nil {
				out = blocked
			} else {
				if actual, rErr := e.Store.GetOperation(id); rErr == nil {
					out = actual
				}
				err = errors.Join(err, bErr)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		now, err := e.securityGroupLinkScope(r)
		if err != nil {
			return err
		}
		if now != scope || e.SecurityGroupPorts == nil || e.SecurityGroupLinks == nil {
			return &policy.Error{Code: domain.CodeOwnership, Message: "native port original authority changed"}
		}
		current, err := e.Store.CheckSecurityGroupLink(id)
		if err != nil {
			return err
		}
		if current.Digest() != plan.Digest() {
			return &policy.Error{Code: domain.CodeOwnership, Message: "native port original plan changed"}
		}
		return nil
	}
	kind, wantDown := "desired", r.DesiredDown()
	if mode == "abort" {
		kind, wantDown = "before", plan.Before.Binding.LinkDown
	}
	var required *securitygroup.Plan
	if !wantDown {
		compiled, cErr := securitygroup.Compile(plan.Policy.Policy)
		if cErr != nil {
			return out, cErr
		}
		required = &compiled
	}
	err = e.SecurityGroupLinks.WithPolicy(ctx, required, guard, func(dispatch func(context.Context, string) error) error {
		if err := guard(); err != nil {
			return err
		}
		if fresh {
			before, err := reader.LinkSnapshot(ctx, plan.VM)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(before, plan.Before) {
				return &policy.Error{Code: domain.CodeUnknownState, Message: "native port preimage differs"}
			}
			if err = guard(); err != nil {
				return err
			}
			return dispatch(ctx, id) // worker owns BeginRPC and its own success witness
		}
		return nil // explicit recovery has no Dispatch call
	}, func() error {
		if err := guard(); err != nil {
			return err
		}
		observed, err := reader.LinkSnapshot(ctx, plan.VM)
		if err != nil {
			return err
		}
		if err = guard(); err != nil {
			return err
		}
		terminal, err := e.Store.FinishSecurityGroupLink(id, kind, observed)
		if terminal.OperationID != "" {
			out = terminal
		}
		return err
	})
	return out, err
}
