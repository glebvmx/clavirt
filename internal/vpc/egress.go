package vpc

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/glebvmx/clavirt/internal/securitygroup"
)

const (
	NATGateway  = "nat_gateway"
	EgressGroup = "security_group"
)

type EgressRule struct {
	Target   string   `json:"target"`
	Protocol string   `json:"protocol"`
	Ports    []uint16 `json:"ports"`
}

type EgressResource struct {
	ID        string       `json:"id,omitempty"`
	Kind      string       `json:"kind"`
	VPCID     string       `json:"vpc_id"`
	Name      string       `json:"name,omitempty"`
	Version   int          `json:"version,omitempty"`
	SubnetIDs []string     `json:"subnet_ids,omitempty"`
	VMIDs     []string     `json:"vm_ids,omitempty"`
	PeerVMIDs []string     `json:"peer_vm_ids,omitempty"`
	Egress    []EgressRule `json:"egress,omitempty"`
}

// Source and resolver are selected by the node owner, never by a tenant.
type EgressProfile struct {
	Source   netip.Addr `json:"source_ipv4"`
	Resolver netip.Addr `json:"resolver_ipv4"`
}

func (p EgressProfile) Valid() bool {
	for _, a := range []netip.Addr{p.Source, p.Resolver} {
		if !a.Is4() || !a.IsGlobalUnicast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			return false
		}
	}
	return p.Source != p.Resolver
}

type externalFlow struct {
	bridge, client, protocol, target string
	port                             uint16
}

// Install the TAP rules only after rendering the routed policy. Public
// destinations must never become ordinary VPC peers or LAN grants.
func (p *RoutePolicy) BindEgress(id string, prefixes []netip.Prefix, resources []EgressResource) error {
	if len(prefixes) == 0 {
		return nil
	}
	if !p.External.Valid() || len(p.Protected) == 0 || p.Uplink == "" {
		return fmt.Errorf("missing node egress profile")
	}
	for _, s := range p.Subnets {
		if s.Prefix.Contains(p.External.Source) || s.Prefix.Contains(p.External.Resolver) {
			return fmt.Errorf("external service overlaps VPC")
		}
	}
	for _, addr := range p.Ingress {
		if addr.Frontend == p.External.Source || addr.Frontend == p.External.Resolver {
			return fmt.Errorf("reserved ALB address")
		}
	}
	for i := range p.SecurityGroups {
		snapshot := &p.SecurityGroups[i]
		if snapshot.VPCID != id {
			continue
		}
		for _, r := range resources {
			if r.Kind != EgressGroup || len(r.PeerVMIDs) > 0 {
				continue
			}
			group := securitygroup.Group{Name: r.ID}
			for _, rule := range r.Egress {
				cidrs := []string{p.External.Resolver.String() + "/32"}
				if rule.Target == "internet" {
					if p.publicCIDRs == nil {
						p.publicCIDRs = publicCIDRs(p.Protected, p.External)
					}
					cidrs = p.publicCIDRs
					if len(cidrs) == 0 {
						return fmt.Errorf("no public egress destinations")
					}
				}
				for _, port := range rule.Ports {
					for chunk := range slices.Chunk(cidrs, 128) {
						group.Egress = append(group.Egress, securitygroup.Rule{Protocol: rule.Protocol, DestinationPort: port, CIDRs: chunk})
						group.Ingress = append(group.Ingress, securitygroup.Rule{Protocol: rule.Protocol, SourcePort: port, CIDRs: chunk})
					}
				}
			}
			used := false
			for j := range snapshot.Ports {
				vm := &snapshot.Ports[j]
				if !slices.Contains(r.VMIDs, vm.ID) {
					continue
				}
				ip, err := netip.ParseAddr(vm.IPv4)
				if err != nil {
					return err
				}
				subnet := findRoutedSubnet(ip, p.Subnets)
				if subnet == nil || subnet.VPCID != id {
					return fmt.Errorf("unbound egress port")
				}
				if !slices.Contains(prefixes, subnet.Prefix) {
					continue
				}
				used = true
				for _, rule := range r.Egress {
					for _, port := range rule.Ports {
						p.externalFlows = append(p.externalFlows, externalFlow{subnet.Bridge, vm.IPv4, rule.Protocol, rule.Target, port})
						if len(p.externalFlows) > 512 {
							return fmt.Errorf("egress flow limit exceeded")
						}
					}
				}
				p.tapBindings = append(p.tapBindings, tapBinding{i, j, r.ID})
			}
			if used {
				p.tapGroups = append(p.tapGroups, tapGroup{i, group})
			}
		}
	}
	return nil
}

type tapBinding struct {
	snapshot, port int
	name           string
}
type tapGroup struct {
	snapshot int
	group    securitygroup.Group
}

func (p *RoutePolicy) InstallEgressGroups() {
	for _, g := range p.tapGroups {
		s := &p.SecurityGroups[g.snapshot]
		s.Groups = append(slices.Clone(s.Groups), g.group)
	}
	for _, b := range p.tapBindings {
		port := &p.SecurityGroups[b.snapshot].Ports[b.port]
		port.Groups = append(slices.Clone(port.Groups), b.name)
	}
}

func privatePrefixes(protected []netip.Prefix, profile EgressProfile) []netip.Prefix {
	prefixes := slices.Clone(protected)
	for _, s := range prohibitedEgress {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	for _, s := range []string{"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24"} {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	for _, ip := range []netip.Addr{profile.Source, profile.Resolver} {
		prefixes = append(prefixes, netip.PrefixFrom(ip, 32))
	}
	return canonicalRoutePrefixes(prefixes)
}

// Subtract excluded prefixes from IPv4 without widening the guest TAP ACL.
func publicCIDRs(protected []netip.Prefix, profile EgressProfile) []string {
	excluded := privatePrefixes(protected, profile)
	var out []string
	var visit func(netip.Prefix)
	visit = func(p netip.Prefix) {
		for _, x := range excluded {
			if !p.Overlaps(x) {
				continue
			}
			if x.Bits() <= p.Bits() {
				return
			}
			b := p.Bits()
			visit(netip.PrefixFrom(p.Addr(), b+1))
			a := p.Addr().As4()
			a[b/8] |= 1 << uint(7-b%8)
			visit(netip.PrefixFrom(netip.AddrFrom4(a), b+1))
			return
		}
		out = append(out, p.String())
	}
	visit(netip.MustParsePrefix("0.0.0.0/0"))
	return out
}

func (p RoutePolicy) externalRules(nat bool) string {
	if len(p.externalFlows) == 0 {
		return ""
	}
	var excluded []string
	for _, prefix := range privatePrefixes(p.Protected, p.External) {
		s := prefix.String()
		if prefix.Bits() == 32 {
			s = prefix.Addr().String()
		}
		excluded = append(excluded, s)
	}
	var out strings.Builder
	rules := map[string]bool{}
	add := func(rule string) {
		if !rules[rule] {
			fmt.Fprintf(&out, "  %s\n", rule)
			rules[rule] = true
		}
	}
	flows := slices.Clone(p.externalFlows)
	slices.SortFunc(flows, func(a, b externalFlow) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
	for _, f := range flows {
		match := "!= { " + strings.Join(excluded, ", ") + " }"
		if f.target == "dns" {
			match = p.External.Resolver.String()
		}
		base := fmt.Sprintf("iifname %q oifname %q ip saddr %s ip daddr %s %s dport %d", f.bridge, p.Uplink, f.client, match, f.protocol, f.port)
		if nat {
			add(base + " snat ip to " + p.External.Source.String())
			continue
		}
		add(base + " ct state 0x2,0x8 accept")
		add(fmt.Sprintf("iifname %q oifname %q ip saddr %s ip daddr %s %s sport %d ct state 0x2 accept", p.Uplink, f.bridge, match, f.client, f.protocol, f.port))
	}
	return out.String()
}

// AddPeerGroups installs a private client and its destination group together.
// Only live ports in this VPC acquire rules. The node may additionally pin
// named members to a Gateway Service or an internal ALB frontend.
func AddPeerGroups(snapshot *PolicySnapshot, resources []EgressResource, members map[[2]string][]string) error {
	for _, r := range resources {
		if len(r.PeerVMIDs) == 0 {
			continue
		}
		if r.Kind != EgressGroup || r.VPCID != snapshot.VPCID || len(r.VMIDs) == 0 || len(r.Egress) == 0 {
			return fmt.Errorf("invalid private service scope")
		}
		client := securitygroup.Group{Name: r.Name}
		server := securitygroup.Group{Name: "peer-" + r.ID}
		for _, g := range snapshot.Groups {
			if g.Name == client.Name || g.Name == server.Name {
				return fmt.Errorf("duplicate service group")
			}
		}
		for _, rule := range r.Egress {
			if rule.Target != "peer" || rule.Protocol != "tcp" {
				return fmt.Errorf("invalid private service protocol")
			}
			for _, port := range rule.Ports {
				client.Egress = append(client.Egress, securitygroup.Rule{Protocol: "tcp", DestinationPort: port, Groups: []string{server.Name}})
				server.Ingress = append(server.Ingress, securitygroup.Rule{Protocol: "tcp", DestinationPort: port, Groups: []string{client.Name}})
				client.Ingress = append(client.Ingress, securitygroup.Rule{Protocol: "tcp", SourcePort: port, Groups: []string{server.Name}})
				server.Egress = append(server.Egress, securitygroup.Rule{Protocol: "tcp", SourcePort: port, Groups: []string{client.Name}})
			}
		}
		snapshot.Groups = append(slices.Clone(snapshot.Groups), client, server)
		assign := func(ids []string, name string) {
			for _, id := range ids {
				key := [2]string{r.VPCID, id}
				members[key] = append(slices.Clone(members[key]), name)
			}
		}
		assign(r.VMIDs, client.Name)
		assign(r.PeerVMIDs, server.Name)
	}
	return nil
}
