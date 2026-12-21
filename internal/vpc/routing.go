package vpc

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
)

const RouteTable = "clavirt_vpc"

var vpcBridgeName = regexp.MustCompile(`^cv[0-9a-f]{13}$`)
var routeInterface = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
var scopedRouteTable = regexp.MustCompile(`^clavirt_vpc_[0-9a-f]{64}$`)
var routeSeal = regexp.MustCompile(`^[0-9a-f]{64}$`)

type RoutedSubnet struct {
	Bridge string
	VPCID  string
	Prefix netip.Prefix
}

// routedFlow is a resolved, stateless permit in one direction.
type routedFlow struct {
	From, To                    netip.Addr
	Protocol                    string
	SourcePort, DestinationPort uint16
}

// RoutePolicy is the complete policy for this node's VPC bridges. Uplink and
// protected ranges must originate in the node's private deployment profile.
type RoutePolicy struct {
	External        EgressProfile
	externalFlows   []externalFlow
	publicCIDRs     []string
	tapBindings     []tapBinding
	tapGroups       []tapGroup
	Table           string
	Seal            string
	Subnets         []RoutedSubnet
	SecurityGroups  []PolicySnapshot // complete groups and authoritative assigned ports
	Uplink          string
	Protected       []netip.Prefix
	Ingress         []LANIngress
	PostgreSQL      []PostgreSQLRoute
	ALBPeer         *ALBPeerForward
	ALBHTTPPeers    []ALBPeerForward
	ServicePeers    []ServicePeerForward
	GatewayServices []GatewayServicePermit
}

var prohibitedEgress = [...]string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
}

// RenderRouteTable emits only the owned inet table. The seal identifies the
// exact authorized topology, while readback must verify all rules as well.
func RenderRouteTable(policy RoutePolicy) (string, error) {
	if !routeSeal.MatchString(policy.Seal) || len(policy.Subnets) > 64 || len(policy.Protected) > 256 {
		return "", fmt.Errorf("invalid route authority or policy exceeds bounds")
	}
	table := policy.Table
	if table == "" {
		table = RouteTable
	}
	if table != RouteTable && !scopedRouteTable.MatchString(table) {
		return "", fmt.Errorf("invalid project route table")
	}
	subnets := append([]RoutedSubnet(nil), policy.Subnets...)
	sort.Slice(subnets, func(i, j int) bool { return subnets[i].Bridge < subnets[j].Bridge })
	var occupied []netip.Prefix
	for i, subnet := range subnets {
		if !vpcBridgeName.MatchString(subnet.Bridge) || subnet.VPCID == "" ||
			i > 0 && subnets[i-1].Bridge == subnet.Bridge {
			return "", fmt.Errorf("invalid or duplicate VPC bridge")
		}
		if _, err := CheckCIDR(subnet.Prefix.String(), occupied); err != nil {
			return "", err
		}
		occupied = append(occupied, subnet.Prefix)
	}

	if len(policy.externalFlows) > 0 {
		if !routeInterface.MatchString(policy.Uplink) || policy.Uplink == "lo" ||
			vpcBridgeName.MatchString(policy.Uplink) || len(policy.Protected) == 0 {
			return "", fmt.Errorf("NAT requires an explicit external uplink and protected IPv4 ranges")
		}
		for _, prefix := range policy.Protected {
			if !prefix.Addr().Is4() || prefix.Masked() != prefix || prefix.Bits() < 1 {
				return "", fmt.Errorf("invalid protected IPv4 route")
			}
		}
	}
	ingress, err := resolveLANIngress(policy.Ingress, subnets)
	if err != nil {
		return "", err
	}
	postgres, err := resolvePostgreSQLRoutes(policy.PostgreSQL, subnets, ingress)
	if err != nil {
		return "", err
	}
	var output bytes.Buffer
	fmt.Fprintf(&output, "table inet %s {\n", table)
	fmt.Fprintf(&output, " chain owner_%s { }\n", policy.Seal)
	renderBoundaryDrop(&output, subnets, ingress, postgres, policy.GatewayServices, "input", "iifname")
	renderBoundaryDrop(&output, subnets, ingress, postgres, policy.GatewayServices, "output", "oifname")
	output.WriteString(" chain forward {\n  type filter hook forward priority -5; policy accept;\n")
	for _, peer := range policy.ServicePeers {
		writeIP := peer.Peer.PostgreSQLWriteIP
		if !writeIP.IsValid() {
			continue
		}
		if peer.LocalAuthority == peer.Peer.Source.Authority &&
			(slices.ContainsFunc(postgres, func(route resolvedPostgreSQLRoute) bool { return route.WriteIP == writeIP }) ||
				slices.ContainsFunc(ingress, func(route resolvedIngress) bool { return route.Frontend == writeIP })) {
			return "", fmt.Errorf("service peer PostgreSQL write address overlaps a local publication")
		}
		if err := peer.render(&output, subnets); err != nil {
			return "", err
		}
	}
	renderPostgreSQLForward(&output, postgres)
	if policy.ALBPeer != nil {
		if err := policy.ALBPeer.render(&output, subnets); err != nil {
			return "", err
		}
	}
	for _, peer := range policy.ALBHTTPPeers {
		if err := peer.render(&output, subnets); err != nil {
			return "", err
		}
	}

	for _, peer := range policy.ServicePeers {
		if peer.Peer.PostgreSQLWriteIP.IsValid() {
			continue
		}
		if err := peer.render(&output, subnets); err != nil {
			return "", err
		}
	}
	for _, subnet := range subnets {
		// If bridge-netfilter is enabled, I03 still owns same-bridge traffic.
		fmt.Fprintf(&output, "  iifname %q oifname %q accept\n", subnet.Bridge, subnet.Bridge)
	}
	flows, err := compileRoutedFlows(policy.SecurityGroups, subnets)
	if err != nil {
		return "", err
	}
	rules, err := resolvedRoutedRules(flows, subnets)
	if err != nil {
		return "", err
	}
	for _, match := range rules {
		fmt.Fprintf(&output, "  %s accept\n", match)
	}
	output.WriteString(policy.externalRules(false))
	renderALBForward(&output, ingress)
	for _, subnet := range subnets {
		fmt.Fprintf(&output, "  iifname %q drop\n  oifname %q drop\n", subnet.Bridge, subnet.Bridge)
	}
	output.WriteString(" }\n")
	renderALBDNAT(&output, ingress)
	renderALBInternalSNAT(&output, ingress)
	renderPostgreSQLDNAT(&output, postgres)
	renderServicePeerPostgreSQLDNAT(&output, policy.ServicePeers)
	if len(policy.externalFlows) > 0 {
		output.WriteString(" chain egress_nat {\n  type nat hook postrouting priority 100; policy accept;\n")
		output.WriteString(policy.externalRules(true))
		output.WriteString(" }\n")
	}
	output.WriteString("}\n")
	return output.String(), nil
}

// nft coalesces anonymous interval sets in readback. Emit the same canonical
// union to compare the entire table under the version-pinned nft executable.
func canonicalRoutePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	sort.Slice(prefixes, func(i, j int) bool {
		a, b := prefixes[i], prefixes[j]
		if a.Addr() == b.Addr() {
			return a.Bits() < b.Bits()
		}
		return a.Addr().Less(b.Addr())
	})
	var result []netip.Prefix
	for _, current := range prefixes {
		for len(result) > 0 {
			last := result[len(result)-1]
			if last.Contains(current.Addr()) {
				current = last
				result = result[:len(result)-1]
				continue
			}
			if last.Bits() == current.Bits() && last.Bits() > 0 {
				parent := netip.PrefixFrom(current.Addr(), current.Bits()-1).Masked()
				if parent.Contains(last.Addr()) {
					current = parent
					result = result[:len(result)-1]
					continue
				}
			}
			break
		}
		result = append(result, current)
	}
	return result
}

func renderBoundaryDrop(output *bytes.Buffer, subnets []RoutedSubnet, ingress []resolvedIngress, postgres []resolvedPostgreSQLRoute, services []GatewayServicePermit, hook, matcher string) {
	fmt.Fprintf(output, " chain %s {\n  type filter hook %s priority -5; policy accept;\n", hook, hook)
	renderALBHostHTTPS(output, ingress, hook)
	if hook == "input" {
		for _, rule := range ingress {
			// Host listeners must never answer on the reserved frontend.
			fmt.Fprintf(output, "  ip daddr %s drop\n", rule.Frontend)
		}
	}
	for _, rule := range postgres {
		fmt.Fprintf(output, "  ip daddr %s drop\n", rule.WriteIP)
	}
	for _, service := range services {
		if service.sshHostUID != 0 {
			if hook == "input" {
				fmt.Fprintf(output, "  iifname %q ip saddr %s ip daddr %s tcp sport %d ct state 0x2 accept\n",
					service.bridge, service.client, service.gateway, service.port)
			} else {
				fmt.Fprintf(output, "  oifname %q ip saddr %s ip daddr %s tcp dport %d meta skuid %d ct state 0x2,0x8 accept\n",
					service.bridge, service.gateway, service.client, service.port, service.sshHostUID)
			}
			continue
		}
		for _, protocol := range gatewayProtocols(service.port) {
			if hook == "input" {
				fmt.Fprintf(output, "  iifname %q ip saddr %s ip daddr %s %s dport %d ct state 0x2,0x8 accept\n",
					service.bridge, service.client, service.gateway, protocol, service.port)
			} else {
				fmt.Fprintf(output, "  oifname %q ip saddr %s ip daddr %s %s sport %d ct state 0x2 accept\n",
					service.bridge, service.gateway, service.client, protocol, service.port)
			}
		}
	}
	for _, subnet := range subnets {
		fmt.Fprintf(output, "  %s %q drop\n", matcher, subnet.Bridge)
	}
	output.WriteString(" }\n")
}

func resolvedRoutedRules(flows []routedFlow, subnets []RoutedSubnet) ([]string, error) {
	rules := make(map[string]bool)
	for _, flow := range flows {
		from, to := findRoutedSubnet(flow.From, subnets), findRoutedSubnet(flow.To, subnets)
		if from == nil || to == nil || from.VPCID != to.VPCID || from.Bridge == to.Bridge {
			return nil, fmt.Errorf("routed permit requires distinct subnets in the same VPC")
		}
		match := fmt.Sprintf("iifname %q oifname %q ip saddr %s ip daddr %s", from.Bridge, to.Bridge, flow.From, flow.To)
		switch flow.Protocol {
		case "icmp":
			if flow.SourcePort != 0 || flow.DestinationPort != 0 {
				return nil, fmt.Errorf("ICMP route permit cannot specify ports")
			}
			match += " ip protocol 1"
		case "tcp", "udp":
			if flow.SourcePort == 0 && flow.DestinationPort == 0 {
				return nil, fmt.Errorf("route permit requires an explicit transport port")
			}
			protocol := 6
			if flow.Protocol == "udp" {
				protocol = 17
			}
			match += fmt.Sprintf(" ip protocol %d", protocol)
			if flow.SourcePort != 0 {
				match += fmt.Sprintf(" %s sport %d", flow.Protocol, flow.SourcePort)
			}
			if flow.DestinationPort != 0 {
				match += fmt.Sprintf(" %s dport %d", flow.Protocol, flow.DestinationPort)
			}
		default:
			return nil, fmt.Errorf("unsupported route permit protocol")
		}
		rules[match] = true
	}
	out := make([]string, 0, len(rules))
	for rule := range rules {
		out = append(out, rule)
	}
	sort.Strings(out)
	return out, nil
}

func findRoutedSubnet(ip netip.Addr, subnets []RoutedSubnet) *RoutedSubnet {
	for i := range subnets {
		p := subnets[i].Prefix
		if p.Contains(ip) && p.Contains(ip.Next()) && ip.Compare(p.Addr().Next()) > 0 {
			return &subnets[i]
		}
	}
	return nil
}
