package vpc

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/glebvmx/clavirt/internal/securitygroup"
)

type routedPort struct {
	securitygroup.Port
	ip     netip.Addr
	subnet RoutedSubnet
}

const maxRoutedPolicyWork = 1000000

// compileRoutedFlows projects the same I03 policy used on TAPs onto the L3
// boundary. A permit requires matching source egress and destination ingress.
func compileRoutedFlows(snapshots []PolicySnapshot, subnets []RoutedSubnet) ([]routedFlow, error) {
	if len(snapshots) > 64 {
		return nil, fmt.Errorf("too many VPC policy scopes")
	}
	assignments := make(map[string]routedPort)
	scopes := make(map[string]bool)
	for _, snapshot := range snapshots {
		if snapshot.ProjectID == "" || snapshot.VPCID == "" || scopes[snapshot.VPCID] || len(snapshot.Ports)+len(assignments) > 64 {
			return nil, fmt.Errorf("invalid VPC route policy scope or port count")
		}
		scopes[snapshot.VPCID] = true
		for _, port := range snapshot.Ports {
			if _, duplicate := assignments[port.ID]; duplicate {
				return nil, fmt.Errorf("duplicate VPC port %q", port.ID)
			}
			ip, err := netip.ParseAddr(port.IPv4)
			if err != nil {
				return nil, err
			}
			subnet := findRoutedSubnet(ip, subnets)
			if subnet == nil || subnet.VPCID != snapshot.VPCID {
				return nil, fmt.Errorf("port %q has no usable address in its VPC", port.ID)
			}
			assignments[port.ID] = routedPort{ip: ip, subnet: *subnet}
		}
	}
	if len(assignments) == 0 {
		return nil, nil
	}
	plan, err := CompileNodePolicy(securitygroup.Policy{}, snapshots)
	if err != nil {
		return nil, err
	}
	groups := make(map[string]securitygroup.Group, len(plan.Policy.Groups))
	for _, group := range plan.Policy.Groups {
		groups[group.Name] = group
	}
	var ports []routedPort
	for _, port := range plan.Policy.Ports {
		assigned := assignments[port.ID]
		assigned.Port = port
		ports = append(ports, assigned)
	}
	var flows []routedFlow
	seen := make(map[routedFlow]bool)
	work := 0
	for _, from := range ports {
		for _, to := range ports {
			if from.subnet.VPCID != to.subnet.VPCID || from.subnet.Bridge == to.subnet.Bridge {
				continue
			}
			outbound := matchingRouteRules(groups, from, to, false, &work)
			inbound := matchingRouteRules(groups, to, from, true, &work)
			work += len(outbound) * len(inbound)
			if work > maxRoutedPolicyWork {
				return nil, fmt.Errorf("expanded VPC route policy exceeds work bound")
			}
			for _, out := range outbound {
				for _, in := range inbound {
					flow, ok := intersectRoutedRules(from.ip, to.ip, out, in)
					if ok && !seen[flow] {
						if len(flows) == 4096 {
							return nil, fmt.Errorf("expanded VPC route policy exceeds permit bound")
						}
						seen[flow] = true
						flows = append(flows, flow)
					}
				}
			}
		}
	}
	return flows, nil
}

func matchingRouteRules(groups map[string]securitygroup.Group, local, peer routedPort, ingress bool, work *int) []securitygroup.Rule {
	var result []securitygroup.Rule
	for _, name := range local.Groups {
		rules := groups[name].Egress
		if ingress {
			rules = groups[name].Ingress
		}
		for _, rule := range rules {
			*work += len(rule.CIDRs) + len(rule.Groups)
			if *work > maxRoutedPolicyWork {
				return nil
			}
			if matchesRoutePeer(rule, peer) {
				result = append(result, rule)
			}
		}
	}
	return result
}

func matchesRoutePeer(rule securitygroup.Rule, peer routedPort) bool {
	for _, group := range rule.Groups {
		if i := sort.SearchStrings(peer.Groups, group); i < len(peer.Groups) && peer.Groups[i] == group {
			return true
		}
	}
	for _, cidr := range rule.CIDRs {
		if netip.MustParsePrefix(cidr).Contains(peer.ip) {
			return true
		}
	}
	return false
}

func intersectRoutedRules(from, to netip.Addr, out, in securitygroup.Rule) (routedFlow, bool) {
	flow := routedFlow{From: from, To: to, Protocol: out.Protocol, SourcePort: out.SourcePort, DestinationPort: out.DestinationPort}
	if flow.Protocol == "all" {
		flow.Protocol = in.Protocol
	}
	if in.Protocol != "all" && in.Protocol != flow.Protocol || flow.Protocol == "all" ||
		flow.SourcePort != 0 && in.SourcePort != 0 && flow.SourcePort != in.SourcePort ||
		flow.DestinationPort != 0 && in.DestinationPort != 0 && flow.DestinationPort != in.DestinationPort {
		return routedFlow{}, false
	}
	if flow.SourcePort == 0 {
		flow.SourcePort = in.SourcePort
	}
	if flow.DestinationPort == 0 {
		flow.DestinationPort = in.DestinationPort
	}
	// The routed boundary requires an explicit service port for transport.
	return flow, flow.Protocol == "icmp" || flow.SourcePort != 0 || flow.DestinationPort != 0
}
