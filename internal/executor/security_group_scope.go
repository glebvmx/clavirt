package executor

import (
	"context"
	"encoding/json"
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

// ConfigureSecurityGroups installs an immutable private profile without adding
// power/enroll/host-mutation grants. Native construction verifies host pins.
func (e *Executor) ConfigureSecurityGroups(p securitygroup.ServerProfile, ports SecurityGroupPortReader, reservations IPReservationPortReader, kernel SecurityGroupKernelRuntime, links ...SecurityGroupLinkRuntime) error {
	if _, err := p.Digest(); err != nil {
		return err
	}
	if e == nil || e.Store == nil || !e.DenyHostMutate || e.Store.Path() != p.Journal || e.ImportSource == nil || e.ImportSource.NodeID != p.NodeID || e.SecurityGroupScope != nil || e.SecurityGroupPorts != nil || e.IPReservationPorts != nil || e.SecurityGroupKernel != nil || e.SecurityGroupLinks != nil || e.SecurityGroupColdLinks != nil || e.SecurityGroupColdGrant != nil || len(e.StaticIPGrants) != 0 || ports == nil || reservations == nil || kernel == nil {
		return denyHostMutateErr()
	}
	if _, ok := reservations.(IPReservationPowerGuard); !ok {
		return denyHostMutateErr()
	}
	if p.Schema == 2 {
		if _, ok := ports.(SecurityGroupLinkReader); !ok || len(links) != 1 || links[0] == nil {
			return denyHostMutateErr()
		}
	} else if len(links) != 0 {
		return denyHostMutateErr()
	}
	var coldGrant *securitygroup.LinkColdProfile
	if len(links) == 1 {
		if cold, ok := links[0].(SecurityGroupLinkColdRuntime); ok {
			g := cold.ColdGrant()
			scope, _ := p.Digest()
			if g.Validate() != nil || g.OriginalScopeSHA256 != scope {
				return denyHostMutateErr()
			}
			if _, ok := ports.(SecurityGroupLinkColdReader); !ok {
				return denyHostMutateErr()
			}
			coldGrant = &g
		}
	}

	raw, _ := json.Marshal(p)
	var owned securitygroup.ServerProfile
	if err := json.Unmarshal(raw, &owned); err != nil {
		return err
	}
	e.SecurityGroupScope = &owned
	e.StaticIPGrants = append([]securitygroup.IPGrant{}, owned.Grants...)
	e.SecurityGroupPorts = ports
	e.IPReservationPorts = reservations
	e.SecurityGroupKernel = kernel
	if len(links) == 1 {
		if coldGrant != nil {
			e.SecurityGroupColdLinks = links[0]
			e.SecurityGroupColdGrant = coldGrant
		} else {
			e.SecurityGroupLinks = links[0]
		}
	}

	return nil
}

func (e *Executor) securityGroupScope(r securitygroup.Request) (string, error) {
	if e != nil && e.SecurityGroupColdLinks != nil {
		return "", denyHostMutateErr()
	}
	if e == nil || e.Store == nil {
		return "", denyHostMutateErr()
	}
	p := e.SecurityGroupScope
	if p == nil {
		if e.DenyHostMutate {
			return "", denyHostMutateErr()
		}
		return "", nil
	} // legacy offline harness only; HTTP requires profile
	if !e.DenyHostMutate || p.Journal != e.Store.Path() || len(r.Members) == 0 || len(r.Members) > 64 {
		return "", denyHostMutateErr()
	}
	digest, err := p.Digest()
	if err != nil {
		return "", denyHostMutateErr()
	}
	allowed := map[string]bool{}
	for _, id := range p.PolicyVMIDs {
		allowed[id] = true
	}
	grants := map[string]securitygroup.IPGrant{}
	for _, g := range p.Grants {
		grants[g.VMID] = g
	}
	for _, m := range r.Members {
		if !allowed[m.VMID] {
			return "", denyHostMutateErr()
		}
		receipt, err := e.Store.IPReservation(m.VMID)
		if err != nil {
			return "", err
		}
		if receipt == nil || !reflect.DeepEqual(receipt.Grant, grants[m.VMID]) {
			return "", &policy.Error{Code: domain.CodeOwnership, Message: "SG requires the exact committed static reservation"}
		}
	}
	return digest, nil
}

func (e *Executor) checkScopedSecurityGroupPort(ctx context.Context, vm domain.VmRecord, b securitygroup.Binding) error {
	if e.SecurityGroupScope == nil {
		return nil
	}
	p := e.SecurityGroupScope
	var grant *securitygroup.IPGrant
	for i := range p.Grants {
		if p.Grants[i].VMID == vm.VmID {
			grant = &p.Grants[i]
			break
		}
	}
	if p.Schema == 2 && grant != nil && b.Network == grant.Network {
		allowed := false
		for _, id := range p.PortVMIDs {
			if id == vm.VmID {
				allowed = true
			}
		}
		reader, ok := e.SecurityGroupPorts.(SecurityGroupLinkReader)
		if allowed && ok && e.SecurityGroupLinks != nil {
			snapshot, err := reader.LinkSnapshot(ctx, vm)
			if err != nil || snapshot.Validate() != nil || snapshot.Binding != b {
				return &policy.Error{Code: domain.CodeUnknownState, Message: "SG persistent-closed native port authority unavailable"}
			}
			return nil // store still requires any NEW enrolled port to be down
		}
	}
	guard, ok := e.IPReservationPorts.(IPReservationPowerGuard)
	if !ok || grant == nil || b.Network != grant.Network || !b.LinkDown {
		return denyHostMutateErr()
	}
	if err := guard.CheckIPReservationPort(ctx, vm, *grant, p.HostUUID); err != nil {
		return &policy.Error{Code: domain.CodeUnknownState, Message: "SG closed live/persistent port authority unavailable"}
	}
	return nil
}
