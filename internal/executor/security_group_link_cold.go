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

// A cold-only runtime cannot grant ordinary native link dispatch. Its private
// grant binds an already acknowledged original connect and a new exact ELF.
type SecurityGroupLinkColdRuntime interface {
	SecurityGroupLinkRuntime
	ColdGrant() securitygroup.LinkColdProfile
}
type SecurityGroupLinkColdReader interface {
	SecurityGroupLinkReader
	LinkColdSnapshot(context.Context, domain.VmRecord, string) (securitygroup.LinkColdObservation, error)
}

func (e *Executor) executeSecurityGroupLinkCold(ctx context.Context, r securitygroup.LinkRequest, mode, scope string) (out domain.Operation, err error) {
	if e.SecurityGroupColdLinks == nil || e.SecurityGroupColdGrant == nil || e.SecurityGroupLinks != nil {
		return out, denyHostMutateErr()
	}
	g := *e.SecurityGroupColdGrant
	grantSHA, err := g.Digest()
	if err != nil || g.OriginalScopeSHA256 != scope || g.VMID != r.VMID || g.Version != r.Version || g.PolicyVersion != r.PolicyVersion {
		return out, denyHostMutateErr()
	}
	reader, ok := e.SecurityGroupPorts.(SecurityGroupLinkColdReader)
	if !ok {
		return out, denyHostMutateErr()
	}
	prior, err := e.Store.GetOperationByClientToken(r.Token)
	if err != nil {
		return out, err
	}
	if prior.OperationID != g.OperationID {
		return out, &policy.Error{Code: domain.CodeOwnership, Message: "cold grant is for another original intent"}
	}
	out, original, _, err := e.Store.PrepareSecurityGroupLink(r, *e.SecurityGroupScope, securitygroup.LinkSnapshot{})
	if err != nil {
		return out, err
	}
	if original.Digest() != g.OriginalPlanSHA256 {
		return out, &policy.Error{Code: domain.CodeOwnership, Message: "cold original plan differs"}
	}
	if out.Status == domain.OpResolved && out.Stage == store.SGLinkColdDone {
		old, err := e.Store.SecurityGroupLinkColdPlan(out.OperationID)
		if err != nil {
			return out, err
		}
		if old.Grant != g {
			return out, &policy.Error{Code: domain.CodeOwnership, Message: "terminal cold grant differs"}
		}
		return out, nil
	}
	if out.Status == domain.OpSucceeded || out.Status == domain.OpResolved {
		return out, &policy.Error{Code: domain.CodeConflict, Message: "original link terminal in another direction"}
	}
	id := out.OperationID
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, busy := e.liveOps[id]; busy {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "original link worker active"}
	}
	e.liveOps[id] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(id)
	defer func() {
		if err != nil {
			if blocked, bErr := e.Store.BlockSecurityGroupLink(id); bErr == nil {
				out = blocked
			} else {
				err = errors.Join(err, bErr)
			}
		}
	}()
	fresh := mode == "cold-contain"
	var plan store.SecurityGroupLinkColdPlan
	if fresh {
		if out.Status != domain.OpBlocked || out.Stage != store.SGLinkAcknowledged {
			return out, &policy.Error{Code: domain.CodeConflict, Message: "original cold attempt exists or connect is not blocked/acknowledged"}
		}
		if err = e.Store.CheckSecurityGroupLinkWitness(id); err != nil {
			return out, err
		}
		// No host effect yet. The fresh grant pins the complete current live XML;
		// it does not claim that this runtime equals the missing legacy preimage.
		before, readErr := reader.LinkSnapshot(ctx, original.VM)
		if readErr != nil {
			return out, readErr
		}
		var reused bool
		plan, reused, err = e.Store.PrepareSecurityGroupLinkCold(g, before)
		if err != nil {
			return out, err
		}
		if reused {
			return out, &policy.Error{Code: domain.CodeConflict, Message: "cold containment exists; use cold-complete without redispatch"}
		}
	} else {
		plan, err = e.Store.CheckSecurityGroupLinkCold(id)
		if err != nil {
			return out, err
		}
		if err = e.Store.CheckSecurityGroupLinkColdWitness(id); err != nil {
			return out, err
		}
	}
	if plan.Grant != g {
		return out, &policy.Error{Code: domain.CodeOwnership, Message: "original cold grant differs"}
	}
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		now, err := e.securityGroupLinkScope(r)
		if err != nil {
			return err
		}
		if now != scope || e.SecurityGroupColdGrant == nil || *e.SecurityGroupColdGrant != g || e.SecurityGroupColdLinks == nil || e.SecurityGroupLinks != nil {
			return &policy.Error{Code: domain.CodeOwnership, Message: "cold containment authority changed"}
		}
		current, err := e.Store.CheckSecurityGroupLinkCold(id)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current, plan) {
			return &policy.Error{Code: domain.CodeOwnership, Message: "cold subplan changed"}
		}
		return nil
	}
	// No post-stop assertion that a removed TAP still exists. The inherited lease
	// remains held through cold proof and atomic SQL finish. The child separately
	// proves the exact sole-participant deny policy BEFORE crossing its stop CAS.
	err = e.SecurityGroupColdLinks.WithPolicy(ctx, nil, guard, func(dispatch func(context.Context, string) error) error {
		if err := guard(); err != nil {
			return err
		}
		if fresh {
			return dispatch(ctx, id)
		}
		return nil
	}, func() error {
		if err := guard(); err != nil {
			return err
		}
		proof, err := reader.LinkColdSnapshot(ctx, original.VM, original.Before.Binding.Device)
		if err != nil {
			return err
		}
		if err = guard(); err != nil {
			return err
		}
		terminal, err := e.Store.FinishSecurityGroupLinkCold(id, grantSHA, proof)
		if terminal.OperationID != "" {
			out = terminal
		}
		return err
	})
	return out, err
}
