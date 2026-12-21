package executor

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

// SecurityGroupPortReader is read-only. A native implementation must prove the
// current UUID/name/node, host-side device/ifindex/MAC/IP and link-down state.
// The private daemon profile wires native readers; clients cannot provide proof.
type SecurityGroupPortReader interface {
	SecurityGroupPort(context.Context, domain.VmRecord) (securitygroup.Binding, error)
}

// PrepareSecurityGroups stages the original full snapshot and all fences only.
// It never applies nft or changes VM connectivity. Same-token replay is read-only
// and returns the original plan; it never authorizes host work after an outage.
func (e *Executor) PrepareSecurityGroups(ctx context.Context, r securitygroup.Request) (domain.Operation, store.SecurityGroupPlan, error) {
	var op domain.Operation
	var plan store.SecurityGroupPlan
	scope, authErr := e.securityGroupScope(r)
	if authErr != nil {
		return op, plan, authErr
	}
	if err := ctx.Err(); err != nil {
		return op, plan, err
	}
	prior, err := e.Store.GetOperationByClientToken(r.Token)
	if err == nil {
		if prior.OpType != store.OpSecurityGroup {
			return prior, plan, &policy.Error{Code: domain.CodeConflict, Message: "SG token belongs to another operation type"}
		}
		plan, err = e.Store.SecurityGroupPlan(prior.OperationID)
		if err != nil {
			return prior, plan, err
		}
		if plan.ScopeSHA256 != scope {
			return prior, plan, &policy.Error{Code: domain.CodeOwnership, Message: "SG original server scope differs"}
		}
		canonical, _, bindErr := securitygroup.Bind(r, plan.Bindings)
		if bindErr != nil {
			return prior, plan, bindErr
		}
		raw, _ := json.Marshal(canonical)
		if prior.OpType != store.OpSecurityGroup || prior.Payload != string(raw) {
			return prior, plan, &policy.Error{Code: domain.CodeConflict, Message: "SG token intent differs"}
		}
		return prior, plan, nil
	}
	var pe *policy.Error
	if !errors.As(err, &pe) || pe.Code != domain.CodeNotFound {
		return op, plan, err
	}
	if e.SecurityGroupPorts == nil {
		return op, plan, &policy.Error{Code: domain.CodePolicyDeny, Message: "authoritative SG port reader required"}
	}
	if len(r.Members) == 0 || len(r.Members) > 64 {
		return op, plan, &policy.Error{Code: domain.CodeUsage, Message: "bounded SG members required"}
	}
	var bindings []securitygroup.Binding
	var rebindVM domain.VmRecord
	for _, member := range r.Members {
		if err := ctx.Err(); err != nil {
			return op, plan, err
		}
		vm, err := e.Store.GetVM(member.VMID)
		if err != nil {
			return op, plan, err
		}
		if vm.Version != member.Version {
			return op, plan, &policy.Error{Code: domain.CodeOCC, Message: "SG VM version differs"}
		}
		binding, err := e.SecurityGroupPorts.SecurityGroupPort(ctx, vm)
		if err != nil {
			return op, plan, err
		}
		if err = e.checkScopedSecurityGroupPort(ctx, vm, binding); err != nil {
			return op, plan, err
		}
		bindings = append(bindings, binding)
		rebindVM = vm
	}
	if r.Rebind {
		before, err := e.Store.SecurityGroupsState()
		if err != nil {
			return op, plan, err
		}
		_, desired, err := securitygroup.Bind(r, bindings)
		if err != nil {
			return op, plan, err
		}
		if err = e.checkSecurityGroupRebind(ctx, before, bindings, desired.Policy, rebindVM); err != nil {
			return op, plan, err
		}
	}
	if err := ctx.Err(); err != nil {
		return op, plan, err
	}
	op, plan, _, err = e.Store.PrepareScopedSecurityGroups(r, bindings, scope)
	return op, plan, err
}
