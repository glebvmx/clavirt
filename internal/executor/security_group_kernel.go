package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

type SecurityGroupKernelRuntime interface {
	Apply(context.Context, *securitygroup.Plan, securitygroup.Plan, func() error, func() error) (securitygroup.KernelObservation, error)
	Observe(context.Context, *securitygroup.Plan, securitygroup.Plan, func() error) (securitygroup.KernelObservation, error)
}

// ExecuteSecurityGroups joins the private scoped HTTP/daemon configuration and
// the existing journal and server port reader to the namespace-pinned runtime;
// clients never supply kernel proof, paths, XML or raw nft. Recoveries observe
// the original request/plan and never dispatch again.
func (e *Executor) ExecuteSecurityGroups(ctx context.Context, r securitygroup.Request, mode string) (out domain.Operation, err error) {
	if _, authErr := e.securityGroupScope(r); authErr != nil {
		return out, authErr
	}
	if mode != "" && mode != "complete" && mode != "abort" && mode != "undispatched" {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "invalid SG reconciliation mode"}
	}
	if e.SecurityGroupPorts == nil || e.SecurityGroupKernel == nil {
		return out, &policy.Error{Code: domain.CodePolicyDeny, Message: "configured native SG authority/runtime required"}
	}
	prior, lookup := e.Store.GetOperationByClientToken(r.Token)
	fresh := false
	if lookup != nil {
		var pe *policy.Error
		if !errors.As(lookup, &pe) || pe.Code != domain.CodeNotFound {
			return out, lookup
		}
		if mode != "" {
			return out, lookup
		}
		fresh = true
	}
	var plan store.SecurityGroupPlan
	out, plan, err = e.PrepareSecurityGroups(ctx, r)
	if err != nil {
		return out, err
	}
	id, original := out.OperationID, out
	finish := func(kind, proof string) (domain.Operation, error) {
		terminal, err := e.Store.FinishSecurityGroups(id, kind, proof)
		if terminal.OperationID == "" {
			terminal = original
		}
		return terminal, err
	}
	if out.Status == domain.OpSucceeded || out.Status == domain.OpResolved {
		if (out.Status == domain.OpSucceeded && (mode == "abort" || mode == "undispatched")) || (out.Status == domain.OpResolved && mode == "complete") {
			return out, &policy.Error{Code: domain.CodeConflict, Message: "SG intent terminal in another direction"}
		}
		return out, nil
	}
	if !fresh && mode == "" {
		return out, &policy.Error{Code: domain.CodeConflict, Message: "SG original intent exists; reconcile without retry"}
	}
	if !fresh && prior.OperationID != out.OperationID {
		return out, &policy.Error{Code: domain.CodeOwnership, Message: "SG original intent differs"}
	}
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, busy := e.liveOps[out.OperationID]; busy {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "SG worker still active"}
	}
	e.liveOps[out.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(out.OperationID)
	reader, runtime := e.SecurityGroupPorts, e.SecurityGroupKernel
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		scope, authErr := e.securityGroupScope(r)
		if authErr != nil {
			return authErr
		}
		if scope != plan.ScopeSHA256 {
			return &policy.Error{Code: domain.CodeOwnership, Message: "SG original server scope changed"}
		}
		if e.SecurityGroupPorts == nil || e.SecurityGroupKernel == nil {
			return denyHostMutateErr()
		}
		if err := e.Store.CheckSecurityGroupIntent(id); err != nil {
			return err
		}
		for i, vm := range plan.VMs {
			b, err := reader.SecurityGroupPort(ctx, vm)
			if err != nil {
				return err
			}
			if err = e.checkScopedSecurityGroupPort(ctx, vm, b); err != nil {
				return err
			}
			if i >= len(plan.Bindings) || !reflect.DeepEqual(b, plan.Bindings[i]) {
				return &policy.Error{Code: domain.CodeOwnership, Message: "SG current port binding differs from original plan"}
			}
			if plan.Request.Rebind {
				if err := e.checkSecurityGroupRebind(ctx, plan.Before, plan.Bindings, plan.Desired.Policy, vm); err != nil {
					return err
				}
			}
		}
		return e.Store.CheckSecurityGroupIntent(id)
	}
	if mode == "undispatched" {
		// Journal stage is the authority here; no host command can have started.
		if err = e.Store.CheckSecurityGroupIntent(out.OperationID); err != nil {
			return out, err
		}
		return finish("undispatched", "server journal proves original dispatch CAS not crossed")
	}
	var before *securitygroup.Plan
	if plan.Before.Version > 0 {
		p, compileErr := securitygroup.Compile(plan.Before.Policy)
		if compileErr != nil {
			return out, compileErr
		}
		before = &p
	}
	dispatched := false
	defer func() {
		if err != nil && dispatched {
			blocked, blockErr := e.Store.BlockSecurityGroups(id, "SG outcome unknown; observe original intent: "+err.Error())
			if blockErr == nil {
				out = blocked
			} else {
				if actual, readErr := e.Store.GetOperation(id); readErr == nil {
					out = actual
				}
				err = errors.Join(err, blockErr)
			}
		}
	}()
	var observation securitygroup.KernelObservation
	if plan.Request.Rebind {
		rebind, ok := runtime.(SecurityGroupRebindRuntime)
		if !ok || before == nil {
			return out, denyHostMutateErr()
		}
		mark := func() error {
			if _, err := e.Store.BeginSecurityGroupApply(id); err != nil {
				return err
			}
			dispatched = true
			return nil
		}
		err = rebind.Rebind(ctx, *before, plan.Desired, mode, guard, mark, func(obs securitygroup.KernelObservation) error {
			kind := "desired"
			if mode == "abort" {
				kind = "before"
			}
			if obs.State != kind {
				return fmt.Errorf("rebind observation differs")
			}
			proof, _ := json.Marshal(map[string]any{"observation": obs, "desired_sha256": plan.Desired.SHA256, "before_version": plan.Before.Version, "rebind": true})
			terminal, finishErr := finish(kind, string(proof))
			out = terminal
			return finishErr
		})
		return out, err
	}
	if mode == "" {
		mark := func() error {
			if _, err := e.Store.BeginSecurityGroupApply(out.OperationID); err != nil {
				return err
			}
			dispatched = true
			return nil
		}
		observation, err = runtime.Apply(ctx, before, plan.Desired, guard, mark)
		if err != nil {
			return out, err
		}
		if observation.State != "desired" {
			return out, fmt.Errorf("SG kernel apply not observed desired")
		}
	} else {
		// Recovery has no Apply call, even when the observed state is unknown.
		observation, err = runtime.Observe(ctx, before, plan.Desired, guard)
		if err != nil {
			return out, err
		}
		want := "desired"
		if mode == "abort" {
			want = "before"
		}
		if observation.State != want {
			return out, &policy.Error{Code: domain.CodeUnknownState, Message: "SG kernel observation does not prove requested resolution"}
		}
	}
	if err = guard(); err != nil {
		return out, err
	}
	proof, _ := json.Marshal(map[string]any{"observation": observation, "desired_sha256": plan.Desired.SHA256, "before_version": plan.Before.Version})
	kind := "desired"
	if mode == "abort" {
		kind = "before"
	}
	return finish(kind, string(proof))
}
