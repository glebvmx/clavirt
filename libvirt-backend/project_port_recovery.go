//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

func (n *ProjectNetworkRuntime) checkColdProjectDomains(vm domain.VmRecord) error {
	state, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	var subnets []projectSubnetDefinition
	for _, network := range state {
		if network.VPCID == "" {
			continue
		}
		definition, err := desiredProjectSubnet(n.profile.Authority(), network)
		if err != nil {
			return err
		}
		subnets = append(subnets, definition)
	}
	domains, err := n.backend.Conn.ListAllDomains(0)
	if err != nil {
		return err
	}
	defer func() {
		for i := range domains {
			domains[i].Free()
		}
	}()
	targetFound := false
	expectedName := vm.LibvirtName
	if expectedName == "" {
		expectedName = vm.Name
	}
	for i := range domains {
		name, err := domains[i].GetName()
		if err != nil {
			return err
		}
		uuid, err := domains[i].GetUUIDString()
		if err != nil {
			return err
		}
		if uuid == vm.LibvirtUUID {
			if name != expectedName {
				return fmt.Errorf("cold target domain name differs")
			}
			targetFound = true
			continue
		}
		if strings.HasPrefix(name, "p-"+n.profile.ID+"--") {
			return fmt.Errorf("another project domain requires reconciliation")
		}
		persistent, err := domains[i].IsPersistent()
		if err != nil {
			return err
		}
		flags := []libvirt.DomainXMLFlags{0}
		if persistent {
			flags = append(flags, libvirt.DOMAIN_XML_INACTIVE)
		}
		for _, flag := range flags {
			xml, err := domains[i].GetXMLDesc(flag)
			if err != nil {
				return err
			}
			for _, subnet := range subnets {
				used, err := referencesProjectSubnet(xml, subnet)
				if err != nil || used {
					return fmt.Errorf("foreign domain project subnet attachment is unconfirmed")
				}
			}
		}
	}
	if !targetFound {
		return fmt.Errorf("cold project domain is absent")
	}
	return nil
}

func (n *ProjectNetworkRuntime) RecoveryProjectBootID(ctx context.Context) (string, error) {
	if n.lease == nil {
		return "", fmt.Errorf("project network lease required")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := n.reader.source.GuardHost(); err != nil {
		return "", err
	}
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func (n *ProjectNetworkRuntime) RecoveryProjectCold(ctx context.Context, vm domain.VmRecord, tap string) (store.ProjectPortColdProof, error) {
	var proof store.ProjectPortColdProof
	if n.profile.MaxVMs != 1 {
		return proof, fmt.Errorf("cold port recovery requires a single-VM project")
	}
	vms, err := n.journal.ListVMs()
	if err != nil {
		return proof, err
	}
	for _, other := range vms {
		if other.VmID == vm.VmID {
			continue
		}
		if other.State != domain.VmDestroyed || other.LibvirtUUID == "" {
			return proof, fmt.Errorf("another project VM requires reconciliation")
		}
		native, err := n.reader.source.Domain(other.LibvirtUUID)
		if !observedProjectPortAbsent(other, native, err) {
			return proof, fmt.Errorf("destroyed project VM still has a native domain")
		}
	}
	if err := n.checkColdProjectDomains(vm); err != nil {
		return proof, err
	}
	bootID, err := n.RecoveryProjectBootID(ctx)
	if err != nil {
		return proof, err
	}
	if !sgTapName.MatchString(tap) {
		return proof, fmt.Errorf("original project TAP identity required")
	}
	policy, err := n.lease.Observe(ctx)
	if err != nil {
		return proof, err
	}
	absent, err := policy.Matches(securitygroup.ProjectDataplane{})
	if err != nil || !absent {
		return proof, fmt.Errorf("cold project firewall must be absent")
	}
	first, err := n.reader.source.Domain(vm.LibvirtUUID)
	if err != nil {
		return proof, err
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if first.UUID != vm.LibvirtUUID || first.Name != name || !first.Shutoff || first.Running || !first.Persistent || first.ManagedSave {
		return proof, fmt.Errorf("exact persistent cold VM without managed save required")
	}
	d, err := n.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return proof, err
	}
	defer d.Free()
	auto, err := d.GetAutostart()
	if err != nil {
		return proof, err
	}
	once, err := d.GetAutostartOnce()
	if err != nil || auto || once {
		return proof, fmt.Errorf("cold project VM autostart must be disabled")
	}
	if _, err := os.Lstat(filepath.Join("/sys/class/net", tap)); !os.IsNotExist(err) {
		return proof, fmt.Errorf("original project TAP must be absent")
	}
	second, err := n.reader.source.Domain(vm.LibvirtUUID)
	if err != nil || first != second {
		return proof, fmt.Errorf("cold project VM changed during observation")
	}
	bootAgain, err := n.RecoveryProjectBootID(ctx)
	if err != nil || bootAgain != bootID {
		return proof, fmt.Errorf("host boot changed during observation")
	}
	proof.BootID = bootID
	proof.HostUUID = n.profile.HostUUID
	proof.FirewallAbsent = true
	proof.Port = securitygroup.LinkColdObservation{UUID: first.UUID, Name: first.Name, PersistentSHA256: sgXMLHash(first.InactiveXML), Shutoff: true, Persistent: true, NoManagedSave: true, NoAutostart: true, NoAutostartOnce: true, TapAbsent: true}
	return proof, nil
}

// RecoveryProjectPort observes the exact native port and its committed policy.
// The caller must hold the project network writer lease.
func (n *ProjectNetworkRuntime) RecoveryProjectPort(ctx context.Context, vm domain.VmRecord, subnetVersion, vpcVersion int) (securitygroup.LinkSnapshot, error) {
	var zero securitygroup.LinkSnapshot
	if n.lease == nil || vm.State != domain.VmActive || vm.SubnetID == "" {
		return zero, fmt.Errorf("active managed project VM and network lease required")
	}
	state, err := n.journal.ProjectNetworks()
	if err != nil {
		return zero, err
	}
	subnet := projectSubnetByID(state, vm.SubnetID)
	vpc := projectSubnetByID(state, subnet.VPCID)
	if subnet.ID != vm.SubnetID || subnet.Version != subnetVersion || vpc.ID != subnet.VPCID || vpc.Version != vpcVersion {
		return zero, fmt.Errorf("project subnet or VPC version differs")
	}
	ports, err := n.projectPorts(ctx, state, "", false)
	if err != nil {
		return zero, err
	}
	desired, err := n.firewallView(state, ports)
	if err != nil {
		return zero, err
	}
	if err := n.verifyFirewall(ctx, desired); err != nil {
		return zero, err
	}
	for _, port := range ports {
		if port.vm.VmID == vm.VmID {
			return port.link, nil
		}
	}
	return zero, fmt.Errorf("project port missing")
}

// SetRecoveryProjectPort performs one live link update after verifying the
// original port and the committed firewall under the same lease.
func (n *ProjectNetworkRuntime) SetRecoveryProjectPort(ctx context.Context, vm domain.VmRecord, subnetVersion, vpcVersion int, before securitygroup.LinkSnapshot, down bool, acknowledge func() error) error {
	current, err := n.RecoveryProjectPort(ctx, vm, subnetVersion, vpcVersion)
	if err != nil || current != before || before.Binding.LinkDown == down {
		return fmt.Errorf("project recovery port preimage differs: %v", err)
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
	return n.changeProjectLinkWithAck(ctx, vm, projectSubnetByID(state, vm.SubnetID), before, down, desired, acknowledge)
}
