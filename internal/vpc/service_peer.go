package vpc

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"

	"github.com/glebvmx/clavirt/internal/securitygroup"
)

// ServicePeer is a single, directed TCP connection between two managed VM
// leases. The private profiles of both owners carry the same endpoints and
// port. Each owner enables its half through its local group. A published
// shared ALB uses an empty group as the switch without joining that group.
type ServicePeer struct {
	Source            ALBPeerVM  `json:"source"`
	Destination       ALBPeerVM  `json:"destination"`
	Port              uint16     `json:"port"`
	LocalGroup        string     `json:"local_group"`
	LocalALB          string     `json:"local_alb_id,omitempty"`
	PostgreSQLWriteIP netip.Addr `json:"postgresql_write_ip,omitzero"`
}

type ServicePeerForward struct {
	Peer           ServicePeer
	LocalAuthority string
}

func (p ServicePeer) validate(authority string) error {
	a, b := p.Source, p.Destination
	if !a.valid() || !b.valid() || a.Authority == b.Authority || a.VPC == b.VPC ||
		a.Subnet == b.Subnet || a.bridge() == b.bridge() || a.VM == b.VM ||
		a.IP == b.IP || a.MAC == b.MAC || p.Port == 0 ||
		!peerLabel.MatchString(p.LocalGroup) || authority != a.Authority && authority != b.Authority ||
		p.PostgreSQLWriteIP.IsValid() && (!p.PostgreSQLWriteIP.Is4() || !p.PostgreSQLWriteIP.IsPrivate() ||
			p.PostgreSQLWriteIP == a.IP || p.PostgreSQLWriteIP == b.IP || p.Port != 5432 || p.LocalALB != "") ||
		p.LocalALB != "" && (!peerALB.MatchString(p.LocalALB) || authority != b.Authority || p.Port != 443) {
		return fmt.Errorf("invalid service peer binding")
	}
	return nil
}

func ValidateServicePeers(authority string, peers []ServicePeer) error {
	if len(peers) > 32 {
		return fmt.Errorf("too many service peer bindings")
	}
	seen := make(map[ServicePeer]bool, len(peers))
	type publication struct {
		source  ALBPeerVM
		address netip.Addr
	}
	sql := make(map[publication]bool)
	for _, peer := range peers {
		if err := peer.validate(authority); err != nil {
			return err
		}
		if peer.Source.Authority == authority && peer.PostgreSQLWriteIP.IsValid() {
			key := publication{peer.Source, peer.PostgreSQLWriteIP}
			if sql[key] {
				return fmt.Errorf("duplicate service peer PostgreSQL publication")
			}
			sql[key] = true
		}
		peer.LocalGroup = ""
		peer.LocalALB = ""
		peer.PostgreSQLWriteIP = netip.Addr{}
		if seen[peer] {
			return fmt.Errorf("duplicate service peer binding")
		}
		seen[peer] = true
	}
	return nil
}

func (p ServicePeer) local(authority string) (local, remote ALBPeerVM, source bool) {
	if authority == p.Source.Authority {
		return p.Source, p.Destination, true
	}
	return p.Destination, p.Source, false
}

// ApplyServicePeers projects the enabled local halves onto the TAP policy.
// Routing checks, including the peer bridge, are enforced separately.
func ApplyServicePeers(authority string, peers []ServicePeer, snapshots []PolicySnapshot, sharedALB *ALBPeerForward) ([]ServicePeerForward, error) {
	if err := ValidateServicePeers(authority, peers); err != nil {
		return nil, err
	}
	var forwards []ServicePeerForward
	for _, peer := range peers {
		local, remote, source := peer.local(authority)
		for i := range snapshots {
			snapshot := &snapshots[i]
			if snapshot.VPCID != local.VPC {
				continue
			}
			for j := range snapshot.Ports {
				port := &snapshot.Ports[j]
				if port.ID != local.VM {
					continue
				}
				enabled := slices.Contains(port.Groups, peer.LocalGroup)
				if peer.LocalALB != "" {
					enabled = sharedALB != nil && sharedALB.Peer.ALB == peer.LocalALB &&
						sharedALB.Peer.Proxy == local && sharedALB.LocalAuthority == authority &&
						slices.Contains(sharedALB.Ports, sharedALB.Peer.HTTP) &&
						slices.ContainsFunc(snapshot.Groups, func(group securitygroup.Group) bool {
							return group.Name == peer.LocalGroup && len(group.Ingress) == 0 && len(group.Egress) == 0
						})
				}
				if !enabled {
					continue
				}
				if port.MAC != local.MAC || port.IPv4 != local.IP.String() {
					return nil, fmt.Errorf("service peer lease differs from the bound TAP")
				}
				key := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", peer.Source.VM, peer.Destination.VM, peer.Port)))
				name := fmt.Sprintf("svc-%x", key[:16])
				address := remote.IP
				if source && peer.PostgreSQLWriteIP.IsValid() {
					address = peer.PostgreSQLWriteIP
				}
				cidrs := []string{address.String() + "/32"}
				toService := securitygroup.Rule{Protocol: "tcp", DestinationPort: peer.Port, CIDRs: cidrs}
				reply := securitygroup.Rule{Protocol: "tcp", SourcePort: peer.Port, CIDRs: cidrs}
				ingress, egress := toService, reply
				if source {
					ingress, egress = reply, toService
				}
				group := securitygroup.Group{Name: name, Ingress: []securitygroup.Rule{ingress}, Egress: []securitygroup.Rule{egress}}
				snapshot.Groups = append(slices.Clone(snapshot.Groups), group)
				port.Groups = append(slices.Clone(port.Groups), name)
				forwards = append(forwards, ServicePeerForward{Peer: peer, LocalAuthority: authority})
			}
		}
	}
	return forwards, nil
}

func (f ServicePeerForward) render(out *bytes.Buffer, subnets []RoutedSubnet) error {
	p := f.Peer
	if err := p.validate(f.LocalAuthority); err != nil {
		return err
	}
	local, remote, _ := p.local(f.LocalAuthority)
	subnet := findRoutedSubnet(local.IP, subnets)
	if subnet == nil || subnet.VPCID != local.VPC || subnet.Bridge != local.bridge() || findRoutedSubnet(remote.IP, subnets) != nil {
		return fmt.Errorf("service peer lease differs from the VPC route owner")
	}
	original := ""
	if p.PostgreSQLWriteIP.IsValid() {
		if findRoutedSubnet(p.PostgreSQLWriteIP, subnets) != nil {
			return fmt.Errorf("service peer PostgreSQL write address overlaps a subnet")
		}
		original = " ct original ip daddr " + p.PostgreSQLWriteIP.String()
	}
	fmt.Fprintf(out, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp dport %d%s ct state 0x2,0x8 accept\n", p.Source.bridge(), p.Destination.bridge(), p.Source.IP, p.Destination.IP, p.Port, original)
	fmt.Fprintf(out, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp sport %d%s ct state 0x2 accept\n", p.Destination.bridge(), p.Source.bridge(), p.Destination.IP, p.Source.IP, p.Port, original)
	return nil
}

// The source owner publishes only the selected sender's SQL traffic.
func renderServicePeerPostgreSQLDNAT(out *bytes.Buffer, forwards []ServicePeerForward) {
	start := out.Len()
	for _, forward := range forwards {
		p := forward.Peer
		if forward.LocalAuthority != p.Source.Authority || !p.PostgreSQLWriteIP.IsValid() {
			continue
		}
		if out.Len() == start {
			out.WriteString(" chain service_peer_postgresql_nat {\n  type nat hook prerouting priority -102; policy accept;\n")
		}
		fmt.Fprintf(out, "  iifname %q ip saddr %s ip daddr %s tcp dport 5432 dnat ip to %s\n",
			p.Source.bridge(), p.Source.IP, p.PostgreSQLWriteIP, p.Destination.IP)
	}
	if out.Len() != start {
		out.WriteString(" }\n")
	}
}
