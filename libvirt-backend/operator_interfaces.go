//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/httpserver"
	"libvirt.org/go/libvirt"
)

// OperatorInterfaces describes the journal's exact local domain. DHCP and
// kernel neighbor entries are observations, never inventory or reservations.
func (b *Backend) OperatorInterfaces(vm domain.VmRecord) ([]httpserver.VMInterface, error) {
	guest, err := b.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return nil, err
	}
	defer guest.Free()
	name, err := guest.GetName()
	expectedName := vm.LibvirtName
	if expectedName == "" {
		expectedName = vm.Name
	}
	if err != nil || name != expectedName {
		return nil, fmt.Errorf("domain identity mismatch")
	}
	raw, err := guest.GetXMLDesc(0)
	if err != nil {
		return nil, err
	}
	var hardware struct {
		Ports []struct {
			MAC struct {
				Address string `xml:"address,attr"`
			} `xml:"mac"`
			Source struct {
				Network string `xml:"network,attr"`
				Bridge  string `xml:"bridge,attr"`
				Device  string `xml:"dev,attr"`
			} `xml:"source"`
		} `xml:"devices>interface"`
	}
	if err := xml.Unmarshal([]byte(raw), &hardware); err != nil {
		return nil, err
	}
	ports := make([]httpserver.VMInterface, 0, len(hardware.Ports))
	for _, port := range hardware.Ports {
		network := port.Source.Network
		if network == "" {
			network = port.Source.Bridge
		}
		if network == "" {
			network = port.Source.Device
		}
		ports = append(ports, httpserver.VMInterface{MAC: strings.ToLower(port.MAC.Address), Network: network})
	}
	active, err := guest.IsActive()
	if err != nil || !active {
		return ports, err
	}
	for _, source := range []struct {
		kind  libvirt.DomainInterfaceAddressesSource
		label string
	}{
		{libvirt.DOMAIN_INTERFACE_ADDRESSES_SRC_LEASE, "DHCP"},
		{libvirt.DOMAIN_INTERFACE_ADDRESSES_SRC_ARP, "кеш соседей"},
	} {
		rows, err := guest.ListAllInterfaceAddresses(source.kind)
		if err == nil {
			mergeOperatorAddresses(ports, rows, source.label)
		}
	}
	return ports, nil
}

func mergeOperatorAddresses(ports []httpserver.VMInterface, rows []libvirt.DomainInterface, source string) {
	for i := range ports {
		port := &ports[i]
		if port.MAC == "" {
			continue
		}
		seen := make(map[string]bool, len(port.Addresses))
		for _, address := range port.Addresses {
			seen[address.IP] = true
		}
		for _, row := range rows {
			if !strings.EqualFold(row.Hwaddr, port.MAC) {
				continue
			}
			for _, address := range row.Addrs {
				ip, err := netip.ParseAddr(address.Addr)
				if err != nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || seen[ip.String()] {
					continue
				}
				port.Addresses = append(port.Addresses, httpserver.VMInterfaceAddress{IP: ip.String(), Source: source})
				seen[ip.String()] = true
			}
		}
	}
}

// OperatorDomains reads the node's inventory, including inactive domains.
func (b *Backend) OperatorDomains(ctx context.Context) ([]host.LookupResult, error) {
	domains, err := b.Conn.ListAllDomains(0)
	if err != nil {
		return nil, mapLibvirtErr(err)
	}
	observed := make([]host.LookupResult, 0, len(domains))
	var incomplete error
	for i := range domains {
		if ctx.Err() == nil {
			snapshot, err := domainSnapshot(&domains[i])
			if err != nil {
				incomplete = errors.New("one or more libvirt domains could not be read")
			} else {
				observed = append(observed, snapshot)
			}
		} else {
			incomplete = ctx.Err()
		}
		_ = domains[i].Free()
	}
	return observed, incomplete
}
