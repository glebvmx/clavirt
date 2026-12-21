package libvirtbackend

import (
	"context"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

var _ executor.IPReservationPowerGuard = (*sgPortReader)(nil)

// CheckIPReservationPort never changes a NIC or guest state. Boot may create a
// new TAP only while its persistent NIC remains closed; an old ifindex is not
// reused as authority for the recreated port. SG reconnect is a separate step.
func (r *sgPortReader) CheckIPReservationPort(ctx context.Context, vm domain.VmRecord, g securitygroup.IPGrant, hostUUID string) error {
	if r == nil || r.source == nil || r.nodeID == "" || r.hostUUID == "" || r.hostUUID != hostUUID || vm.NodeID != r.nodeID || vm.Version < 1 || !vm.DataProtected || (vm.State != domain.VmActive && vm.State != domain.VmStopped) {
		return fmt.Errorf("IPAM power requires protected local active/stopped owner")
	}
	if _, err := g.Validate(); err != nil {
		return err
	}
	if vm.VmID != g.VMID || vm.LibvirtUUID != g.UUID || vm.NodeID != g.NodeID || vm.Mac != g.MAC || vm.IP != g.IPv4 || vm.ReservedIP != g.IPv4 {
		return fmt.Errorf("IPAM power assignment differs")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.source.GuardHost(); err != nil {
		return err
	}
	first, err := r.source.Domain(vm.LibvirtUUID)
	if err != nil {
		return err
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if first.Name != name || first.UUID != vm.LibvirtUUID || !first.Persistent || first.Running == first.Shutoff || first.ManagedSave {
		return fmt.Errorf("IPAM power UUID/name/state is unknown")
	}
	_, network, down, err := sgPortXML(first.InactiveXML, vm, false)
	if err != nil || network != g.Network || !down {
		return fmt.Errorf("IPAM power requires matching closed persistent NIC")
	}
	var device string
	var tap sgTapObservation
	if first.Running {
		device, network, down, err = sgPortXML(first.LiveXML, vm, true)
		if err != nil || network != g.Network || !down {
			return fmt.Errorf("IPAM power requires matching closed live NIC")
		}
		tap, err = r.source.Tap(device)
		if err != nil {
			return err
		}
		if tap.IfIndex < 1 || tap.IfIndex != tap.IfLink || tap.TunFlags&3 != 2 || tap.Namespace == 0 || tap.SysfsPath != "/sys/devices/virtual/net/"+device {
			return fmt.Errorf("IPAM power live target is not a local TAP")
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	second, err := r.source.Domain(vm.LibvirtUUID)
	if err != nil {
		return err
	}
	if first != second {
		return fmt.Errorf("IPAM power domain changed while observing")
	}
	if first.Running {
		again, err := r.source.Tap(device)
		if err != nil {
			return err
		}
		if tap != again {
			return fmt.Errorf("IPAM power TAP changed while observing")
		}
	}
	if err = r.source.GuardHost(); err != nil {
		return err
	}
	return ctx.Err()
}
