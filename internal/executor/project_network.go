package executor

import (
	"context"
	"net/netip"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// ProjectNetworkBackend provides the exclusive node writer and independent
// observations. A nil observation without an error proves the resource absent.
type ProjectNetworkBackend interface {
	LockProjectNetwork(context.Context) (unlock func(), err error)
	OccupiedIPv4(context.Context) ([]netip.Prefix, error)
	ObserveProjectNetwork(context.Context, store.ProjectNetworkPlan) (*store.ProjectNetwork, error)
	ApplyProjectNetwork(context.Context, store.ProjectNetworkPlan) error
}

// ProjectSubnetVMBackend validates an exact bridge and confirms the inactive
// libvirt attachment while the node writer lock is held.
type ProjectSubnetVMBackend interface {
	ProjectNetworkBackend
	ValidateProjectSubnet(context.Context, store.ProjectSubnetLease) error
	ConfirmClosedProjectPort(context.Context, store.ProjectSubnetLease, string) error
}

// Subnet power holds the same node lease as policy changes. The persistent
// port stays closed across boots, even after successfully opening the live port.
type ProjectSubnetPowerBackend interface {
	ProjectSubnetVMBackend
	CheckProjectPower(context.Context, domain.VmRecord, bool) error
	ConfigureProjectPort(context.Context, domain.VmRecord, bool) error
	ObserveProjectPower(context.Context, domain.VmRecord, bool) error
}

func (e *Executor) lockProjectPower(ctx context.Context, vm domain.VmRecord, hooks *powerRunHooks) (ProjectSubnetPowerBackend, func(), error) {
	if vm.SubnetID == "" {
		return nil, func() {}, nil
	}
	backend, ok := e.ProjectNetwork.(ProjectSubnetPowerBackend)
	if !ok || !e.Store.ProjectScoped() || e.DenyHostMutate || hooks != nil {
		return nil, nil, &policy.Error{Code: domain.CodePolicyDeny, Message: "subnet VM power requires the I03 policy-before-link path"}
	}
	unlock, err := backend.LockProjectNetwork(ctx)
	return backend, unlock, err
}

func (e *Executor) ProjectSubnetVMConfigured() bool {
	_, configured := e.ProjectNetwork.(ProjectSubnetVMBackend)
	return configured && e.Store.ProjectScoped() && !e.DenyHostMutate && e.Provisioner != nil && e.Host != nil
}

func (e *Executor) ExecuteProjectNetwork(ctx context.Context, request store.ProjectNetworkRequest, token string) (domain.Operation, store.ProjectNetworkPlan, error) {
	var op domain.Operation
	var plan store.ProjectNetworkPlan
	backend := e.ProjectNetwork
	if backend == nil || !e.Store.ProjectScoped() || e.DenyHostMutate {
		return op, plan, &policy.Error{Code: domain.CodePolicyDeny, Message: "private project network backend required"}
	}

	if request.ALB != nil {
		alb, ok := backend.(interface{ ProjectALBConfigured() bool })
		if !ok || !alb.ProjectALBConfigured() {
			return op, plan, &policy.Error{Code: domain.CodePolicyDeny, Message: "private project ALB backend required"}
		}
	}
	if request.PostgreSQL != nil {
		postgres, ok := backend.(interface{ ProjectPostgreSQLConfigured() bool })
		if !ok || !postgres.ProjectPostgreSQLConfigured() {
			return op, plan, &policy.Error{Code: domain.CodePolicyDeny, Message: "private project PostgreSQL backend required"}
		}
	}
	unlock, err := backend.LockProjectNetwork(ctx)
	if err != nil {
		return op, plan, err
	}
	defer unlock()
	op, plan, found, err := e.Store.ReplayProjectNetwork(request, token)
	if err != nil {
		return op, plan, err
	}
	if !found {
		if guard, ok := backend.(interface {
			CheckProjectNetworkRequest(context.Context, store.ProjectNetworkRequest) error
		}); ok {
			if err := guard.CheckProjectNetworkRequest(ctx, request); err != nil {
				return op, plan, err
			}
		}
		var occupied []netip.Prefix
		if request.ID == "" && request.VPCID == "" {
			occupied, err = backend.OccupiedIPv4(ctx)
			if err != nil {
				return op, plan, err
			}
		}
		if guard, ok := backend.(interface {
			CheckProjectNetworkPlan(context.Context, store.ProjectNetworkPlan) error
		}); ok {
			preview, err := e.Store.PreviewProjectNetwork(request, token, occupied)
			if err != nil {
				return op, plan, err
			}
			if err := guard.CheckProjectNetworkPlan(ctx, preview); err != nil {
				return op, plan, err
			}
		}
		op, plan, _, err = e.Store.PrepareProjectNetwork(request, token, occupied)
	}
	if err != nil || op.Status == domain.OpSucceeded {
		return op, plan, err
	}
	alb := request.ALB
	return e.applyPreparedNetwork(ctx, op, plan, alb != nil && alb.ID != "" && !alb.Delete)
}

// The caller holds the node writer lease through observation and commit.
func (e *Executor) applyPreparedNetwork(ctx context.Context, op domain.Operation, plan store.ProjectNetworkPlan, albUpdate bool) (domain.Operation, store.ProjectNetworkPlan, error) {
	backend := e.ProjectNetwork
	unknown := &policy.Error{Code: domain.CodeUnknownState, Message: "retain the original network intent until node state is verified"}
	observed, err := backend.ObserveProjectNetwork(ctx, plan)
	if err != nil {
		return op, plan, unknown
	}
	if op.Status == domain.OpPending || !store.SameProjectNetwork(observed, plan.After) {
		if !store.SameProjectNetwork(observed, plan.Before) {
			return op, plan, unknown
		}
		if albUpdate && ctx.Err() != nil {
			return op, plan, unknown
		}
		if op.Status == domain.OpPending {
			err = e.Store.ClaimProjectNetwork(op.OperationID)
		} else {
			err = e.Store.ResumeProjectNetwork(op.OperationID, observed)
		}
		if err != nil {
			return op, plan, err
		}
		if albUpdate {
			// Once the journal records dispatch, the guest can finish even if
			// the caller leaves. Keep the same lease through firewall readback.
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
			defer cancel()
		}
		// The backend return alone does not prove the outcome. Always observe
		// the live resource before committing, including on backend errors.
		_ = backend.ApplyProjectNetwork(ctx, plan)
		observed, err = backend.ObserveProjectNetwork(ctx, plan)
	}
	if err != nil || !store.SameProjectNetwork(observed, plan.After) {
		return op, plan, unknown
	}
	if err := e.Store.FinishProjectNetwork(op.OperationID, observed); err != nil {
		return op, plan, err
	}
	op, err = e.Store.GetOperation(op.OperationID)
	return op, plan, err
}
