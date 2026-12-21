//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net"

	"libvirt.org/go/libvirt"
)

func (b *Backend) ownedProjectSubnet(d projectSubnetDefinition) (*libvirt.Network, bool, error) {
	network, err := b.Conn.LookupNetworkByName(d.name)
	if errors.Is(err, libvirt.ERR_NO_NETWORK) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	active, err := verifyNativeProjectSubnet(network, d)
	if err != nil {
		network.Free()
		return nil, false, err
	}
	return network, active, nil
}

func verifyNativeProjectSubnet(network *libvirt.Network, d projectSubnetDefinition) (bool, error) {
	persistent, err := network.IsPersistent()
	if err != nil || !persistent {
		return false, fmt.Errorf("project subnet must be persistent")
	}
	autostart, err := network.GetAutostart()
	if err != nil || autostart {
		return false, fmt.Errorf("project subnet autostart must be disabled")
	}
	active, err := network.IsActive()
	if err != nil {
		return false, err
	}
	flags := libvirt.NetworkXMLFlags(0)
	if active {
		flags = libvirt.NETWORK_XML_INACTIVE
	}
	inactive, err := network.GetXMLDesc(flags)
	if err != nil {
		return false, err
	}
	if err := d.verify(inactive); err != nil {
		return false, err
	}
	if !active {
		return false, nil
	}
	live, err := network.GetXMLDesc(0)
	if err != nil {
		return false, err
	}
	if err := d.verify(live); err != nil {
		return false, err
	}
	return true, nil
}

// The executor must hold its namespace writer lock. guarded verifies the
// complete owned firewall that must already protect the bridge by name.
func (b *Backend) ensureProjectSubnet(d projectSubnetDefinition, guarded func() error) error {
	if guarded == nil {
		return fmt.Errorf("project subnet requires the VPC route firewall")
	}
	if err := guarded(); err != nil {
		return err
	}
	network, active, err := b.ownedProjectSubnet(d)
	if err != nil {
		return err
	}
	if network != nil && active {
		defer network.Free()
		return nil
	}
	if err := requireProjectBridgeAbsent(d.bridge); err != nil {
		if network != nil {
			network.Free()
		}
		return err
	}
	if network == nil {
		network, err = b.Conn.NetworkDefineXMLFlags(d.text(), libvirt.NETWORK_DEFINE_VALIDATE)
		if err != nil {
			return err
		}
	}
	defer network.Free()
	return startVerifiedProjectSubnet(network, d, guarded)
}

func startVerifiedProjectSubnet(network *libvirt.Network, d projectSubnetDefinition, guarded func() error) error {
	if active, err := verifyNativeProjectSubnet(network, d); err != nil || active {
		return fmt.Errorf("project subnet definition is not the expected inactive network: %v", err)
	}
	if err := guarded(); err != nil {
		return err
	}
	if err := network.Create(); err != nil {
		return err
	}
	if active, err := verifyNativeProjectSubnet(network, d); err != nil || !active {
		return fmt.Errorf("active project subnet readback unavailable: %v", err)
	}
	return nil
}

func requireProjectBridgeAbsent(name string) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, iface := range interfaces {
		if iface.Name == name {
			return fmt.Errorf("project subnet bridge name is still in use")
		}
	}
	return nil
}

func referencesProjectSubnet(raw string, d projectSubnetDefinition) (bool, error) {
	root, err := parseCopyNetworkXML(raw)
	if err != nil {
		return false, err
	}
	if root.XMLName != (xml.Name{Local: "domain"}) {
		return false, fmt.Errorf("cannot verify domain references for project subnet")
	}
	devices, err := root.one("devices")
	if err != nil {
		return false, err
	}
	for _, iface := range devices.all("interface") {
		for _, source := range iface.all("source") {
			if source.attr("network") == d.name || source.attr("bridge") == d.bridge {
				return true, nil
			}
		}
	}
	return false, nil
}

func (b *Backend) checkProjectSubnetConsumers(d projectSubnetDefinition) error {
	domains, err := b.Conn.ListAllDomains(0)
	if err != nil {
		return err
	}
	defer func() {
		for i := range domains {
			domains[i].Free()
		}
	}()
	for i := range domains {
		persistent, err := domains[i].IsPersistent()
		if err != nil {
			return err
		}
		flags := []libvirt.DomainXMLFlags{0}
		if persistent {
			flags = append(flags, libvirt.DOMAIN_XML_INACTIVE)
		}
		for _, flag := range flags {
			raw, err := domains[i].GetXMLDesc(flag)
			if err != nil {
				return err
			}
			used, err := referencesProjectSubnet(raw, d)
			if err != nil {
				return err
			}
			if used {
				return fmt.Errorf("project subnet is still referenced by a domain")
			}
		}
	}
	return nil
}

func (b *Backend) checkProjectSubnetUnused(d projectSubnetDefinition, network *libvirt.Network, active bool) error {
	if err := b.checkProjectSubnetConsumers(d); err != nil {
		return err
	}
	if !active {
		return requireProjectBridgeAbsent(d.bridge)
	}
	ports, err := network.ListAllPorts(0)
	if err != nil {
		return err
	}
	for i := range ports {
		ports[i].Free()
	}
	if len(ports) != 0 {
		return fmt.Errorf("project subnet still has registered libvirt ports")
	}
	return nil
}

// Keep the previous firewall until both active and persistent definitions
// are gone. The caller must independently verify the absent postimage.
func (b *Backend) removeProjectSubnet(d projectSubnetDefinition, guarded func() error) error {
	if guarded == nil {
		return fmt.Errorf("project subnet removal requires its VPC route firewall")
	}
	if err := guarded(); err != nil {
		return err
	}
	network, active, err := b.ownedProjectSubnet(d)
	if err != nil {
		return err
	}
	if network != nil {
		defer network.Free()
	}
	if err := b.checkProjectSubnetUnused(d, network, active); err != nil {
		return err
	}
	if network == nil {
		return nil
	}
	if active {
		if err := network.Destroy(); err != nil {
			return err
		}
	}
	if active, err := verifyNativeProjectSubnet(network, d); err != nil || active {
		return fmt.Errorf("project subnet stopped readback unavailable: %v", err)
	}
	if err := network.Undefine(); err != nil {
		return err
	}
	return requireProjectBridgeAbsent(d.bridge)
}
