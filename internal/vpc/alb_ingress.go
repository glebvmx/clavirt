package vpc

import (
	"bytes"
	"fmt"
	"net/netip"
	"sort"
)

const albListenerPorts = "{ 80, 443, 2222 }"

// LANIngress is a publication of a host-reserved LAN IP to one confirmed
// single-NIC project proxy. The LAN interface and prefix come from node
// authority. Ordinary LAN routes to a VPC address remain denied.
type LANIngress struct {
	Interface            string
	Clients              netip.Prefix
	Frontend             netip.Addr
	Proxy                netip.Addr
	HostHTTPS            bool
	FrontendHTTPSClients []netip.Addr
}

type resolvedIngress struct {
	LANIngress
	bridge string
}

func resolveLANIngress(rules []LANIngress, subnets []RoutedSubnet) ([]resolvedIngress, error) {
	if len(rules) > 64 {
		return nil, fmt.Errorf("too many ALB publications on the node")
	}
	out := make([]resolvedIngress, 0, len(rules))
	frontends := make(map[netip.Addr]bool, len(rules))
	proxies := make(map[netip.Addr]bool, len(rules))
	for _, rule := range rules {
		bridge := findRoutedSubnet(rule.Proxy, subnets)
		if !routeInterface.MatchString(rule.Interface) || rule.Interface == "lo" || vpcBridgeName.MatchString(rule.Interface) ||
			!rule.Clients.Addr().Is4() || !rule.Clients.Addr().IsPrivate() || rule.Clients.Masked() != rule.Clients ||
			rule.Clients.Bits() < 16 || rule.Clients.Bits() > 30 ||
			!rule.Frontend.Is4() || !rule.Clients.Contains(rule.Frontend) || !rule.Clients.Contains(rule.Frontend.Next()) ||
			rule.Frontend == rule.Clients.Addr() ||
			findRoutedSubnet(rule.Frontend, subnets) != nil || bridge == nil ||
			frontends[rule.Frontend] || proxies[rule.Proxy] {
			return nil, fmt.Errorf("ALB publication has invalid or duplicate LAN/VPC authority")
		}
		for _, subnet := range subnets {
			if rule.Clients.Overlaps(subnet.Prefix) {
				return nil, fmt.Errorf("ALB client LAN overlaps a VPC subnet")
			}
		}
		frontends[rule.Frontend], proxies[rule.Proxy] = true, true
		clients := make(map[netip.Addr]bool, len(rule.FrontendHTTPSClients))
		if len(rule.FrontendHTTPSClients) > 16 {
			return nil, fmt.Errorf("too many internal ALB frontend clients")
		}
		for _, client := range rule.FrontendHTTPSClients {
			subnet := findRoutedSubnet(client, subnets)
			if subnet == nil || subnet.Bridge != bridge.Bridge || client == rule.Proxy || clients[client] {
				return nil, fmt.Errorf("internal ALB frontend client is outside the proxy subnet")
			}
			clients[client] = true
		}
		out = append(out, resolvedIngress{LANIngress: rule, bridge: bridge.Bridge})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Frontend.Less(out[j].Frontend) })
	return out, nil
}

func renderALBForward(output *bytes.Buffer, rules []resolvedIngress) {
	for _, rule := range rules {
		// The original destination match distinguishes a connection that used
		// the published frontend from direct attempts to reach the proxy IP.
		fmt.Fprintf(output, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp dport %s ct original ip daddr %s ct state 0x2,0x8 accept\n",
			rule.Interface, rule.bridge, rule.Clients, rule.Proxy, albListenerPorts, rule.Frontend)
		fmt.Fprintf(output, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp sport %s ct original ip daddr %s ct state 0x2 accept\n",
			rule.bridge, rule.Interface, rule.Proxy, rule.Clients, albListenerPorts, rule.Frontend)
	}
}

func renderALBDNAT(output *bytes.Buffer, rules []resolvedIngress) {
	if len(rules) == 0 {
		return
	}
	output.WriteString(" chain ingress_nat {\n  type nat hook prerouting priority -100; policy accept;\n")
	for _, rule := range rules {
		fmt.Fprintf(output, "  iifname %q ip saddr %s ip daddr %s tcp dport %s dnat ip to %s\n",
			rule.Interface, rule.Clients, rule.Frontend, albListenerPorts, rule.Proxy)
		for _, client := range rule.FrontendHTTPSClients {
			fmt.Fprintf(output, "  iifname %q ip saddr %s ip daddr %s tcp dport 443 dnat ip to %s\n", rule.bridge, client, rule.Frontend, rule.Proxy)
		}
	}
	output.WriteString(" }\n")
	var local bytes.Buffer
	for _, rule := range rules {
		if rule.HostHTTPS {
			fmt.Fprintf(&local, "  ip saddr %s ip daddr %s tcp dport 443 dnat ip to %s\n",
				rule.Frontend, rule.Frontend, rule.Proxy)
		}
	}
	if local.Len() != 0 {
		output.WriteString(" chain ingress_local_nat {\n  type nat hook output priority -100; policy accept;\n")
		output.Write(local.Bytes())
		output.WriteString(" }\n")
	}
}

func renderALBInternalSNAT(output *bytes.Buffer, rules []resolvedIngress) {
	var entries bytes.Buffer
	for _, rule := range rules {
		for _, client := range rule.FrontendHTTPSClients {
			fmt.Fprintf(&entries, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp dport 443 ct original ip saddr %s ct original ip daddr %s snat ip to %s\n", rule.bridge, rule.bridge, client, rule.Proxy, client, rule.Frontend, rule.Frontend)
		}
	}
	if entries.Len() != 0 {
		output.WriteString(" chain ingress_internal_snat {\n  type nat hook postrouting priority 100; policy accept;\n")
		output.Write(entries.Bytes())
		output.WriteString(" }\n")
	}
}

func renderALBHostHTTPS(output *bytes.Buffer, rules []resolvedIngress, hook string) {
	for _, rule := range rules {
		if !rule.HostHTTPS {
			continue
		}
		// Match the published connection in both directions so a direct
		// connection to the proxy IP cannot use this exception.
		if hook == "input" {
			fmt.Fprintf(output, "  iifname %q ip saddr %s ip daddr %s tcp sport 443 ct original ip saddr %s ct original ip daddr %s ct state 0x2 accept\n",
				rule.bridge, rule.Proxy, rule.Frontend, rule.Frontend, rule.Frontend)
		} else {
			fmt.Fprintf(output, "  oifname %q ip saddr %s ip daddr %s tcp dport 443 ct original ip saddr %s ct original ip daddr %s ct state 0x2,0x8 accept\n",
				rule.bridge, rule.Frontend, rule.Proxy, rule.Frontend, rule.Frontend)
		}
	}
}
