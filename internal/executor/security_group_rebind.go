package executor

import (
	"context"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

type SecurityGroupRebindReader interface {
	CheckSecurityGroupRebind(context.Context, domain.VmRecord, securitygroup.Binding, securitygroup.Binding) error
}

type SecurityGroupRebindRuntime interface {
	Rebind(context.Context, securitygroup.Plan, securitygroup.Plan, string, func() error, func() error, func(securitygroup.KernelObservation) error) error
}

func (e *Executor) checkSecurityGroupRebind(ctx context.Context, before store.SecurityGroupState, bindings []securitygroup.Binding, desired securitygroup.Policy, vm domain.VmRecord) error {
	if e.SecurityGroupScope == nil || e.SecurityGroupScope.Schema != 2 || e.SecurityGroupLinks == nil || e.SecurityGroupColdLinks != nil {
		return denyHostMutateErr()
	}
	if err := securitygroup.ValidateRebind(before.Policy, before.Bindings, desired, bindings); err != nil {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: err.Error()}
	}
	reader, ok := e.SecurityGroupPorts.(SecurityGroupRebindReader)
	if !ok {
		return denyHostMutateErr()
	}
	if _, ok := e.SecurityGroupKernel.(SecurityGroupRebindRuntime); !ok {
		return denyHostMutateErr()
	}
	if err := reader.CheckSecurityGroupRebind(ctx, vm, before.Bindings[0], bindings[0]); err != nil {
		return &policy.Error{Code: domain.CodeUnknownState, Message: "closed replacement/old absent native proof unavailable"}
	}
	return nil
}
