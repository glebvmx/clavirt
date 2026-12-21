package libvirtbackend

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

type sgDomainObservation struct {
	Name, UUID, LiveXML, InactiveXML          string
	Running, Persistent, Shutoff, ManagedSave bool
}

type sgTapObservation struct {
	IfIndex, IfLink int
	TunFlags        uint64
	SysfsPath       string
	Namespace       uint64
}

type sgPortSource interface {
	GuardHost() error
	Domain(string) (sgDomainObservation, error)
	Tap(string) (sgTapObservation, error)
}

type sgPortReader struct {
	nodeID   string
	hostUUID string
	source   sgPortSource
}

var _ executor.SecurityGroupPortReader = (*sgPortReader)(nil)
var sgTapName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

// sgPortXML uses the existing bounded XML tree, with stricter identity/NIC
// checks. Nothing is normalized back to libvirt or written to a domain.
func sgPortXML(raw string, vm domain.VmRecord, live bool) (device, network string, down bool, err error) {
	n, err := parseCopyNetworkXML(raw)
	if err != nil {
		return "", "", false, err
	}
	if n.XMLName.Space != "" || n.XMLName.Local != "domain" {
		return "", "", false, fmt.Errorf("SG requires domain XML")
	}
	for _, child := range n.Children {
		if child.XMLName.Space != "" {
			return "", "", false, fmt.Errorf("SG custom domain extension unsupported")
		}
	}
	var validate func(*copyNetworkXML) error
	validate = func(v *copyNetworkXML) error {
		seen := map[string]bool{}
		for _, a := range v.Attrs {
			key := a.Name.Space + "/" + a.Name.Local
			if seen[key] {
				return fmt.Errorf("duplicate SG XML attribute")
			}
			seen[key] = true
		}
		if v.XMLName.Local == "commandline" {
			return fmt.Errorf("custom QEMU command line unsupported for SG port authority")
		}
		for i := range v.Children {
			if err := validate(&v.Children[i]); err != nil {
				return err
			}
		}
		return nil
	}
	if err = validate(&n); err != nil {
		return "", "", false, err
	}
	name, err := n.one("name")
	if err != nil {
		return "", "", false, err
	}
	uuid, err := n.one("uuid")
	if err != nil {
		return "", "", false, err
	}
	expected := vm.LibvirtName
	if expected == "" {
		expected = vm.Name
	}
	if strings.TrimSpace(name.Text) != expected || strings.TrimSpace(uuid.Text) != vm.LibvirtUUID || len(name.Children) != 0 || len(uuid.Children) != 0 {
		return "", "", false, fmt.Errorf("SG live XML identity differs")
	}
	devices, err := n.one("devices")
	if err != nil {
		return "", "", false, err
	}
	for _, d := range devices.Children {
		if d.XMLName.Local == "hostdev" || d.XMLName.Local == "redirdev" {
			return "", "", false, fmt.Errorf("SG network-capable passthrough unsupported")
		}
	}
	nic, err := devices.one("interface")
	if err != nil {
		return "", "", false, err
	}
	typ := nic.attr("type")
	if typ != "bridge" && typ != "network" {
		return "", "", false, fmt.Errorf("SG requires bridge/network tap")
	}
	allowed := map[string]bool{"mac": true, "source": true, "target": true, "model": true, "driver": true, "alias": true, "address": true, "link": true, "rom": true, "boot": true, "mtu": true}
	seen := map[string]bool{}
	for _, c := range nic.Children {
		if c.XMLName.Space != "" || !allowed[c.XMLName.Local] || seen[c.XMLName.Local] || len(c.Children) != 0 || strings.TrimSpace(c.Text) != "" {
			return "", "", false, fmt.Errorf("unsupported or duplicate SG NIC child")
		}
		seen[c.XMLName.Local] = true
	}
	mac, err := nic.one("mac")
	if err != nil {
		return "", "", false, err
	}
	gotMAC, err := net.ParseMAC(mac.attr("address"))
	if err != nil || len(gotMAC) != 6 || gotMAC[0]&1 != 0 || !strings.EqualFold(gotMAC.String(), vm.Mac) {
		return "", "", false, fmt.Errorf("SG live MAC differs")
	}
	model, err := nic.one("model")
	if err != nil || model.attr("type") != "virtio" {
		return "", "", false, fmt.Errorf("SG requires virtio tap")
	}
	source, err := nic.one("source")
	if err != nil {
		return "", "", false, err
	}
	if (typ == "bridge" && source.attr("bridge") == "") || (typ == "network" && (source.attr("network") == "" || (live && source.attr("bridge") == ""))) {
		return "", "", false, fmt.Errorf("SG source bridge missing from live XML")
	}
	network = typ + ":" + source.attr(typ)
	if !live {
		link, err := copyNetworkLink(nic)
		return "", network, link == "down", err
	}
	target, err := nic.one("target")
	if err != nil {
		return "", "", false, err
	}
	device = target.attr("dev")
	if !sgTapName.MatchString(device) || device == "lo" || len(target.Attrs) != 1 {
		return "", "", false, fmt.Errorf("SG requires explicit supported host target")
	}
	link, err := copyNetworkLink(nic)
	if err != nil {
		return "", "", false, err
	}
	return device, network, link == "down", nil
}

func (r *sgPortReader) SecurityGroupPort(ctx context.Context, vm domain.VmRecord) (securitygroup.Binding, error) {
	return r.port(ctx, vm, false)
}

// IPReservationPort proves closed persistent NIC, plus a closed live TAP when active.
// It never learns an address or modifies libvirt.
func (r *sgPortReader) IPReservationPort(ctx context.Context, vm domain.VmRecord) (securitygroup.Binding, error) {
	if vm.State == domain.VmStopped {
		return r.coldIPReservationPort(ctx, vm)
	}
	return r.port(ctx, vm, true)
}

// Cold admission never treats an inactive XML target as current TAP authority.
func (r *sgPortReader) coldIPReservationPort(ctx context.Context, vm domain.VmRecord) (securitygroup.Binding, error) {
	var out securitygroup.Binding
	if r == nil || r.source == nil || r.nodeID == "" || vm.NodeID != r.nodeID || vm.Version < 1 || vm.State != domain.VmStopped || !vm.DataProtected || vm.LibvirtUUID == "" {
		return out, fmt.Errorf("IPAM protected stopped local VM required")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if err := r.source.GuardHost(); err != nil {
		return out, err
	}
	first, err := r.source.Domain(vm.LibvirtUUID)
	if err != nil {
		return out, err
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if first.Name != name || first.UUID != vm.LibvirtUUID || !first.Persistent || first.Running || !first.Shutoff || first.ManagedSave {
		return out, fmt.Errorf("IPAM actual persistent SHUTOFF identity required")
	}
	_, network, down, err := sgPortXML(first.InactiveXML, vm, false)
	if err != nil || !down {
		return out, fmt.Errorf("IPAM cold persistent NIC must be closed")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	second, err := r.source.Domain(vm.LibvirtUUID)
	if err != nil {
		return out, err
	}
	if first != second {
		return out, fmt.Errorf("IPAM cold domain changed while observing")
	}
	if err = r.source.GuardHost(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	return securitygroup.Binding{VMID: vm.VmID, Version: vm.Version, UUID: vm.LibvirtUUID, NodeID: r.nodeID, Name: name, Network: network, MAC: strings.ToLower(vm.Mac), IPv4: vm.IP, LinkDown: true}, nil
}

func (r *sgPortReader) port(ctx context.Context, vm domain.VmRecord, reservation bool) (securitygroup.Binding, error) {
	return r.readPort(ctx, vm, reservation, nil)
}
func (r *sgPortReader) readPort(ctx context.Context, vm domain.VmRecord, reservation bool, snapshot *sgDomainObservation) (securitygroup.Binding, error) {
	if r == nil || r.source == nil || r.nodeID == "" || vm.NodeID != r.nodeID || vm.Version < 1 || vm.State != domain.VmActive || !vm.DataProtected || vm.LibvirtUUID == "" {
		return securitygroup.Binding{}, fmt.Errorf("SG protected active local VM required")
	}
	return r.readPortIdentity(ctx, vm, reservation, snapshot)
}

// Project VPC callers establish ownership using the exact project journal and
// original address lease. The live identity checks are shared with I03.
func (r *sgPortReader) readPortIdentity(ctx context.Context, vm domain.VmRecord, reservation bool, snapshot *sgDomainObservation) (securitygroup.Binding, error) {
	var out securitygroup.Binding
	// IP is copied only from the authoritative journal, never learned from the
	// guest/DHCP. Empty imported IP remains empty; Bind/admission then refuses.
	var err error
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = r.source.GuardHost(); err != nil {
		return out, err
	}
	first, err := r.source.Domain(vm.LibvirtUUID)
	if err != nil {
		return out, err
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if !first.Running || !first.Persistent || first.ManagedSave || first.UUID != vm.LibvirtUUID || first.Name != name {
		return out, fmt.Errorf("SG live UUID/name/state differs")
	}
	dev, network, down, err := sgPortXML(first.LiveXML, vm, true)
	if err != nil {
		return out, err
	}
	if reservation {
		_, persistentNetwork, persistentDown, err := sgPortXML(first.InactiveXML, vm, false)
		if err != nil || !down || !persistentDown || network != persistentNetwork {
			return out, fmt.Errorf("IP reservation requires matching closed live and persistent NICs")
		}
	}
	tap, err := r.source.Tap(dev)
	if err != nil {
		return out, err
	}
	if tap.IfIndex < 1 || tap.IfIndex != tap.IfLink || tap.TunFlags&3 != 2 || tap.Namespace == 0 || tap.SysfsPath != "/sys/devices/virtual/net/"+dev {
		return out, fmt.Errorf("SG target is not an identity-bound local TAP")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	second, err := r.source.Domain(vm.LibvirtUUID)
	if err != nil {
		return out, err
	}
	again, err := r.source.Tap(dev)
	if err != nil {
		return out, err
	}
	if first != second || tap != again {
		return out, fmt.Errorf("SG domain/tap changed while observing")
	}
	if err = r.source.GuardHost(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if snapshot != nil {
		*snapshot = first
	}
	return securitygroup.Binding{VMID: vm.VmID, Version: vm.Version, UUID: vm.LibvirtUUID, NodeID: r.nodeID, Name: name, Network: network, IfIndex: tap.IfIndex, Device: dev, MAC: strings.ToLower(vm.Mac), IPv4: vm.IP, LinkDown: down}, nil
}
