package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// Static postimage is server-derived, never caller-provided YAML. It supplies
// no route/DNS, disables DHCP/IPv6/RA/link-local and changes no live network.
func (p GuestNetworkProfile) postimage() ([]byte, error) {
	if p.StaticAssignment == nil {
		return guestNetworkPostimage(p.MAC), nil
	}
	g := *p.StaticAssignment
	if _, err := g.Validate(); err != nil {
		return nil, err
	}
	if g.VMID != p.UUID || g.UUID != p.UUID || g.NodeID != p.Source.ID || g.MAC != p.MAC || g.Network != "network:"+p.Network {
		return nil, fmt.Errorf("static guest assignment identity/network differs")
	}
	prefix, _ := netip.ParsePrefix(g.CIDR)
	return []byte(fmt.Sprintf("network:\n  version: 2\n  ethernets:\n    id0:\n      match:\n        macaddress: \"%s\"\n      addresses:\n        - %s/%d\n      dhcp4: false\n      dhcp6: false\n      accept-ra: false\n      link-local: []\n      optional: true\n", p.MAC, g.IPv4, prefix.Bits())), nil
}

// A static address must belong to the single pinned isolated IPv4 subnet and
// must not use the bridge address or any DHCP range/reservation (even same MAC).
func (p GuestNetworkProfile) checkStaticNetwork(raw string) error {
	if p.StaticAssignment == nil {
		return nil
	}
	if _, err := p.postimage(); err != nil {
		return err
	}
	var network struct {
		IPs []struct {
			Family  string `xml:"family,attr"`
			Address string `xml:"address,attr"`
			Netmask string `xml:"netmask,attr"`
			Prefix  string `xml:"prefix,attr"`
			DHCP    []struct {
				Ranges []struct {
					Start string `xml:"start,attr"`
					End   string `xml:"end,attr"`
				} `xml:"range"`
				Hosts []struct {
					IP string `xml:"ip,attr"`
				} `xml:"host"`
			} `xml:"dhcp"`
		} `xml:"ip"`
	}
	if err := xml.Unmarshal([]byte(raw), &network); err != nil || len(network.IPs) != 1 {
		return fmt.Errorf("static guest needs one isolated IPv4 subnet")
	}
	subnet := network.IPs[0]
	bridge, err := netip.ParseAddr(subnet.Address)
	if err != nil || !bridge.Is4() || !bridge.IsGlobalUnicast() || bridge.String() != subnet.Address || (subnet.Family != "" && subnet.Family != "ipv4") {
		return fmt.Errorf("static bridge IPv4 differs")
	}
	bits := 0
	if subnet.Netmask != "" && subnet.Prefix == "" {
		mask := net.ParseIP(subnet.Netmask).To4()
		if mask == nil {
			return fmt.Errorf("static subnet mask invalid")
		}
		ones, width := net.IPMask(mask).Size()
		if width != 32 {
			return fmt.Errorf("static subnet mask not contiguous")
		}
		bits = ones
	} else if subnet.Prefix != "" && subnet.Netmask == "" {
		bits, err = strconv.Atoi(subnet.Prefix)
		if err != nil || strconv.Itoa(bits) != subnet.Prefix {
			return fmt.Errorf("static subnet prefix invalid")
		}
	} else {
		return fmt.Errorf("static subnet needs one mask or prefix")
	}
	if bits < 1 || bits > 30 {
		return fmt.Errorf("static subnet prefix unsupported")
	}
	g := *p.StaticAssignment
	prefix := netip.PrefixFrom(bridge, bits).Masked()
	address, _ := netip.ParseAddr(g.IPv4)
	if prefix.String() != g.CIDR || address == bridge {
		return fmt.Errorf("static guest CIDR/bridge address differs")
	}
	if len(subnet.DHCP) > 1 {
		return fmt.Errorf("static subnet DHCP shape ambiguous")
	}
	for _, dhcp := range subnet.DHCP {
		if len(dhcp.Ranges) > 64 || len(dhcp.Hosts) > 256 {
			return fmt.Errorf("static DHCP metadata exceeds bounds")
		}
		for _, r := range dhcp.Ranges {
			lo, le := netip.ParseAddr(r.Start)
			hi, he := netip.ParseAddr(r.End)
			if le != nil || he != nil || !lo.Is4() || !hi.Is4() || lo.String() != r.Start || hi.String() != r.End || !prefix.Contains(lo) || !prefix.Contains(hi) || lo.Compare(hi) > 0 {
				return fmt.Errorf("static DHCP range invalid")
			}
			if lo.Compare(address) <= 0 && address.Compare(hi) <= 0 {
				return fmt.Errorf("static guest overlaps DHCP range")
			}
		}
		for _, h := range dhcp.Hosts {
			ip, e := netip.ParseAddr(h.IP)
			if e != nil || !ip.Is4() || ip.String() != h.IP || !prefix.Contains(ip) || ip == address {
				return fmt.Errorf("static guest overlaps or cannot validate DHCP reservation")
			}
		}
	}
	return nil
}
