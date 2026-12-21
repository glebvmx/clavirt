// Package securitygroup compiles an explicit, stateless IPv4 VM-port policy.
// It does not discover devices, allocate addresses, load nft, or own VM lifecycle.
package securitygroup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
)

const (
	Profile   = "netdev-static-ipv4-v1"
	Table     = "clavirt_i03"
	MaxInput  = 1 << 20
	MaxOutput = 2 << 20
)

// Policy is a complete desired snapshot. A caller must separately prove port
// ownership, address reservations, OCC, persistence and safe connectivity order.
type Policy struct {
	Profile string  `json:"profile"`
	Groups  []Group `json:"groups"`
	Ports   []Port  `json:"ports"`
}

type Group struct {
	Name    string `json:"name"`
	Ingress []Rule `json:"ingress"`
	Egress  []Rule `json:"egress"`
}

// Peers are an allow union. Group references resolve from this same snapshot,
// including all its current member addresses; an empty referenced group denies.
type Rule struct {
	Protocol        string   `json:"protocol"` // tcp, udp, icmp, all
	SourcePort      uint16   `json:"source_port,omitempty"`
	DestinationPort uint16   `json:"destination_port,omitempty"`
	CIDRs           []string `json:"cidrs,omitempty"`
	Groups          []string `json:"groups,omitempty"`
}

type Port struct {
	ID     string   `json:"id"`
	Device string   `json:"device"` // existing host end of a tap/veth, never guest end
	MAC    string   `json:"mac"`
	IPv4   string   `json:"ipv4"` // fixed unicast; DHCP/IPv6 are not admitted
	Groups []string `json:"groups"`
}

type Plan struct {
	Profile string `json:"profile"`
	SHA256  string `json:"sha256"`
	Policy  Policy `json:"policy"`
	NFT     string `json:"nft"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
var deviceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

func uniqueNames(names []string) error {
	seen := map[string]bool{}
	for _, name := range names {
		if !identifier.MatchString(name) || seen[name] {
			return fmt.Errorf("invalid or duplicate name %q", name)
		}
		seen[name] = true
	}
	return nil
}

// Compile copies its input, validates the complete graph and emits one nft
// transaction replacing only its own table. There is deliberately no writer.
func Compile(input Policy) (Plan, error) {
	var result Plan
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > MaxInput {
		return result, fmt.Errorf("policy exceeds input bound")
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return result, err
	}
	if p.Profile != Profile || len(p.Groups) > 64 || len(p.Ports) == 0 || len(p.Ports) > 64 {
		return result, fmt.Errorf("explicit profile and 1..64 ports/0..64 groups required")
	}
	groups, err := canonicalizeGroups(p.Groups)
	if err != nil {
		return result, err
	}
	ids, devices, ips, macs := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range p.Ports {
		port := &p.Ports[i]
		if !identifier.MatchString(port.ID) || ids[port.ID] || !deviceName.MatchString(port.Device) || devices[port.Device] || port.Device == "lo" {
			return result, fmt.Errorf("unique valid port/device required")
		}
		ids[port.ID] = true
		devices[port.Device] = true
		ip, err := netip.ParseAddr(port.IPv4)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ips[port.IPv4] {
			return result, fmt.Errorf("unique fixed unicast IPv4 required")
		}
		ips[port.IPv4] = true
		mac, err := net.ParseMAC(port.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || macs[mac.String()] {
			return result, fmt.Errorf("unique unicast Ethernet MAC required")
		}
		port.MAC = mac.String()
		macs[port.MAC] = true
		if err := uniqueNames(port.Groups); err != nil {
			return result, err
		}
		for _, ref := range port.Groups {
			if _, ok := groups[ref]; !ok {
				return result, fmt.Errorf("unknown attached group")
			}
		}
		sort.Strings(port.Groups)
	}
	sort.Slice(p.Ports, func(i, j int) bool { return p.Ports[i].ID < p.Ports[j].ID })
	canonical, _ := json.Marshal(p)
	sum := sha256.Sum256(canonical)
	digest := hex.EncodeToString(sum[:])
	nft, err := render(p, digest)
	if err != nil {
		return result, err
	}
	return Plan{Profile: Profile, SHA256: digest, Policy: p, NFT: nft}, nil
}

// NormalizeGroups validates and canonicalizes group rules before any TAP exists.
func NormalizeGroups(input []Group) ([]Group, error) {
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > MaxInput {
		return nil, fmt.Errorf("policy exceeds input bound")
	}
	var groups []Group
	if err := json.Unmarshal(raw, &groups); err != nil {
		return nil, err
	}
	_, err = canonicalizeGroups(groups)
	return groups, err
}

func canonicalizeGroups(input []Group) (map[string]Group, error) {
	if len(input) > 64 {
		return nil, fmt.Errorf("too many policy groups")
	}
	groups := map[string]Group{}
	totalRules := 0
	for _, g := range input {
		totalRules += len(g.Ingress) + len(g.Egress)
		if !identifier.MatchString(g.Name) || len(g.Ingress)+len(g.Egress) > 256 {
			return nil, fmt.Errorf("invalid group or too many rules")
		}
		if _, found := groups[g.Name]; found {
			return nil, fmt.Errorf("duplicate group")
		}
		groups[g.Name] = g
	}
	if totalRules > 4096 {
		return nil, fmt.Errorf("too many policy rules")
	}
	for i := range input {
		g := &input[i]
		for _, rules := range [][]Rule{g.Ingress, g.Egress} {
			for j := range rules {
				r := &rules[j]
				if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "icmp" && r.Protocol != "all" {
					return nil, fmt.Errorf("unsupported protocol")
				}
				if (r.Protocol == "icmp" || r.Protocol == "all") && (r.SourcePort != 0 || r.DestinationPort != 0) {
					return nil, fmt.Errorf("ports require tcp or udp")
				}
				if len(r.CIDRs)+len(r.Groups) == 0 || len(r.CIDRs)+len(r.Groups) > 128 {
					return nil, fmt.Errorf("bounded explicit peers required")
				}
				if err := uniqueNames(r.Groups); err != nil {
					return nil, err
				}
				for _, ref := range r.Groups {
					if _, ok := groups[ref]; !ok {
						return nil, fmt.Errorf("unknown group reference")
					}
				}
				seen := map[string]bool{}
				for k, text := range r.CIDRs {
					prefix, err := netip.ParsePrefix(text)
					if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || seen[text] {
						return nil, fmt.Errorf("canonical unique IPv4 CIDR required")
					}
					seen[text] = true
					r.CIDRs[k] = prefix.String()
				}
				sort.Strings(r.CIDRs)
				sort.Strings(r.Groups)
			}
			sort.Slice(rules, func(a, b int) bool {
				x, _ := json.Marshal(rules[a])
				y, _ := json.Marshal(rules[b])
				return string(x) < string(y)
			})
		}
	}
	sort.Slice(input, func(i, j int) bool { return input[i].Name < input[j].Name })
	return groups, nil
}

func render(p Policy, digest string) (string, error) {
	text, _, err := buildKernelView(p, digest, Table)
	return text, err
}
