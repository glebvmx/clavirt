//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

// Wait only for contention before the owner has performed any network writes.
func lockProjectNetworkForBoot(ctx context.Context, lock func(context.Context) (func(), error)) (func(), error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		unlock, err := lock(ctx)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return unlock, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("project network boot mutex: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// A missing firewall can be restored with live guests only if every managed
// port is closed and no VM is owned by an unfinished operation. Opening a port
// requires a separate, explicitly recorded intent.
func checkClosedBootPorts(ports []projectPort, fence func(string) (string, error), observe func(domain.VmRecord) (projectPort, error)) error {
	for _, port := range ports {
		if !port.link.Binding.LinkDown {
			return fmt.Errorf("project TAP %s is not closed", port.vm.VmID)
		}
		owner, err := fence(port.vm.VmID)
		if err != nil {
			return err
		}
		if owner != "" {
			return fmt.Errorf("project TAP %s has an active fence", port.vm.VmID)
		}
		current, err := observe(port.vm)
		if err != nil {
			return err
		}
		if current.vpcID != port.vpcID || current.link != port.link {
			return fmt.Errorf("project TAP %s changed during boot", port.vm.VmID)
		}
	}
	return nil
}

func bootKeepsClosedStop(vm domain.VmRecord, op domain.Operation, binding store.PowerNodeBinding, hostUUID string) bool {
	return op.VmID == vm.VmID && op.OpType == domain.OpStop && op.Status == domain.OpBlocked &&
		op.Stage == "ambiguous_host_outcome" && op.ErrorCode == string(domain.CodeUnknownState) &&
		op.ErrorMessage == host.ShutoffWaitTimeout(vm.Name, vm.LibvirtUUID, "running").Message &&
		op.ExpectedVmVersion != nil && *op.ExpectedVmVersion == vm.Version &&
		binding == (store.PowerNodeBinding{NodeID: vm.NodeID, HostUUID: hostUUID, LibvirtUUID: vm.LibvirtUUID, Name: vm.Name})
}

// On an owner restart preserve the original closed port and its absent rules.
// The caller still requires an exact existing table before returning ready.
func (n *ProjectNetworkRuntime) bootObservedProjectPorts(ports []projectPort) ([]projectPort, error) {
	policyPorts := make([]projectPort, 0, len(ports))
	for _, port := range ports {
		vm := port.vm
		if port.link.Binding.LinkDown && n.attachmentsForVM(vm.Name) == nil {
			fence, err := n.journal.FencingOpID(vm.VmID)
			if err != nil {
				return nil, err
			}
			if fence != "" {
				op, err := n.journal.GetOperation(fence)
				if err != nil {
					return nil, err
				}
				binding, found, err := n.journal.PowerBinding(fence)
				if err != nil {
					return nil, err
				}
				if found && bootKeepsClosedStop(vm, op, binding, n.profile.HostUUID) {
					continue
				}
			}
		}
		policyPorts = append(policyPorts, port)
	}
	return policyPorts, nil
}

// RestoreProjectSubnets materializes committed networks for a planned cold
// start. Pending intents, open ports with missing policy, and unexpected
// libvirt definitions require operator reconciliation.
func (n *ProjectNetworkRuntime) RestoreProjectSubnets(ctx context.Context) error {
	unlock, err := lockProjectNetworkForBoot(ctx, n.LockProjectNetwork)
	if err != nil {
		return err
	}
	defer unlock()
	if err := n.journal.CheckProjectNetworkIdle(); err != nil {
		return err
	}
	state, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	ports, err := n.projectPorts(ctx, state, "", false)
	if err != nil {
		return err
	}
	desired, err := n.firewallView(state, ports)
	if err != nil {
		return err
	}
	policy, err := n.lease.Observe(ctx)
	if err != nil {
		return err
	}
	matches, err := policy.Matches(desired)
	if err != nil {
		return err
	}

	type inactiveSubnet struct {
		definition projectSubnetDefinition
		network    *libvirt.Network
	}
	var inactive []inactiveSubnet
	activeCount := 0
	for _, item := range state {
		if item.VPCID == "" {
			continue
		}
		definition, err := desiredProjectSubnet(n.profile.Authority(), item)
		if err != nil {
			return err
		}
		network, active, err := n.backend.ownedProjectSubnet(definition)
		if err != nil {
			return err
		}
		if network == nil {
			return fmt.Errorf("committed subnet definition is absent: %s", item.ID)
		}
		defer network.Free()
		if active {
			activeCount++
			continue
		}
		if err := requireProjectBridgeAbsent(definition.bridge); err != nil {
			return err
		}
		inactive = append(inactive, inactiveSubnet{definition, network})
	}
	if len(inactive) == 0 {
		observed, err := n.bootObservedProjectPorts(ports)
		if err != nil {
			return err
		}
		if len(observed) != len(ports) {
			closed, err := n.firewallView(state, observed)
			if err != nil {
				return err
			}
			matchesClosed, err := policy.Matches(closed)
			if err != nil {
				return err
			}
			if matchesClosed {
				return nil
			}
			return fmt.Errorf("blocked subnet stop policy does not match the closed port")
		}
	}
	if matches && len(inactive) == 0 {
		return nil
	}
	if !matches && len(inactive) == 0 && (n.AdminSSHUID != 0 || n.WithdrawSSH) && n.previousGatewayServices == nil && n.retiringPeers == nil {
		// The owner is booting under the exclusive project network lock. Only
		// transition from the exact same policy without the new SSH permits.
		uid := n.AdminSSHUID
		n.AdminSSHUID = 0
		if n.WithdrawSSH {
			n.AdminSSHUID = 1000
		}
		old, e := n.firewallView(state, ports)
		n.AdminSSHUID = uid
		if e != nil {
			return e
		}
		exact, e := policy.Matches(old)
		if e != nil {
			return e
		}
		if exact {
			unfinished, e := n.journal.ListIncompleteOperations()
			if e != nil || len(unfinished) > 0 {
				return fmt.Errorf("project operations pending during SSH transition")
			}
			return n.lease.Replace(ctx, old, desired)
		}
	}
	if len(inactive) == 0 && (n.previousGatewayServices != nil || n.retiringPeers != nil) {
		unfinished, err := n.journal.ListIncompleteOperations()
		if err != nil {
			return err
		}
		if len(unfinished) != 0 {
			return fmt.Errorf("unfinished operation %s requires reconciliation", unfinished[0].OperationID)
		}
		var before securitygroup.ProjectDataplane
		if old := n.retiringPeers; old != nil {
			before, err = n.firewallViewWithPeers(state, ports, n.albLAN, n.gatewayServices, old.ALB, old.HTTP, old.Services)
		} else {
			before, err = n.firewallViewWithProfiles(state, ports, n.albLAN, *n.previousGatewayServices)
		}
		if err != nil {
			return err
		}
		return n.lease.Replace(ctx, before, desired)
	}
	if !matches && len(inactive) == 0 && n.albLAN != nil && (n.albLAN.PreviousHostHTTPS != nil || n.albLAN.PreviousInternalFrontendHTTPSClients != nil) {
		unfinished, err := n.journal.ListIncompleteOperations()
		if err != nil {
			return err
		}
		if len(unfinished) != 0 {
			return fmt.Errorf("unfinished operation %s requires reconciliation", unfinished[0].OperationID)
		}
		previous := *n.albLAN
		if previous.PreviousHostHTTPS != nil {
			previous.HostHTTPSFrontends = *previous.PreviousHostHTTPS
		}
		if previous.PreviousInternalFrontendHTTPSClients != nil {
			previous.InternalFrontendHTTPSClients = *previous.PreviousInternalFrontendHTTPSClients
		}
		before, err := n.firewallViewWithProfiles(state, ports, &previous, n.gatewayServices)
		if err != nil {
			return err
		}
		return n.lease.Replace(ctx, before, desired)
	}
	unfinished, err := n.journal.ListIncompleteOperations()
	if err != nil {
		return err
	}
	if len(unfinished) != 0 {
		return fmt.Errorf("unfinished operation %s requires reconciliation", unfinished[0].OperationID)
	}
	if len(ports) != 0 {
		if matches || len(inactive) != 0 {
			return fmt.Errorf("active project TAPs require the exact committed network and firewall")
		}
		before := securitygroup.ProjectDataplane{}
		absent, err := policy.Matches(before)
		if err != nil {
			return err
		}
		if !absent {
			// A recovered guest can have a new, closed TAP while the owner
			// still enforces the exact committed route-only policy.
			before, err = n.firewallView(state, nil)
			if err != nil {
				return err
			}
			routeOnly, err := policy.Matches(before)
			if err != nil || !routeOnly {
				return fmt.Errorf("cannot initialize firewall over an unconfirmed network preimage")
			}
		}
		if err := checkClosedBootPorts(ports, n.journal.FencingOpID, func(vm domain.VmRecord) (projectPort, error) {
			return n.projectPort(ctx, vm, projectSubnetByID(state, vm.SubnetID))
		}); err != nil {
			return err
		}
		return n.lease.Replace(ctx, before, desired)
	}
	if !matches {
		empty := securitygroup.ProjectDataplane{}
		if absent, err := policy.Matches(empty); err != nil || !absent || activeCount != 0 {
			return fmt.Errorf("cannot initialize firewall over an unconfirmed network preimage")
		}
		if err := n.lease.Replace(ctx, empty, desired); err != nil {
			return err
		}
	}
	for _, subnet := range inactive {
		if err := startVerifiedProjectSubnet(subnet.network, subnet.definition, func() error {
			return n.verifyFirewall(ctx, desired)
		}); err != nil {
			return err
		}
	}
	return nil
}
