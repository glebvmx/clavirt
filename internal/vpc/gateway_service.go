package vpc

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"

	"github.com/glebvmx/clavirt/internal/securitygroup"
)

// GatewayService admits one live project VM to a node listener on its own
// subnet gateway. SSHHostUID instead admits the selected non-root node
// account to SSH on that VM, through the same interface and lease.
type GatewayService struct {
	Client     ALBPeerVM `json:"client"`
	Port       uint16    `json:"port"`
	LocalGroup string    `json:"local_group"`
	SSHHostUID uint32    `json:"ssh_host_uid,omitempty"`
	VaultLink  string    `json:"vault_link,omitempty"`
}

type GatewayServicePermit struct {
	bridge     string
	client     netip.Addr
	gateway    netip.Addr
	port       uint16
	sshHostUID uint32
}

// DNS is the only owner listener using both transports. In particular,
// keep all previous high ports TCP-only and SSH host-initiated.
func gatewayProtocols(port uint16) []string {
	if port == 53 {
		return []string{"tcp", "udp"}
	}
	return []string{"tcp"}
}

func (s GatewayService) vaultEndpoint() (string, uint32, bool) {
	return "", 0, false
}

func ValidateGatewayServices(authority string, services []GatewayService) error {
	if len(services) > 32 {
		return fmt.Errorf("too many gateway services")
	}
	seen := make(map[GatewayService]bool, len(services))
	for _, service := range services {
		_, _, vault := service.vaultEndpoint()
		if !service.Client.valid() || service.Client.Authority != authority ||
			service.VaultLink != "" && !vault ||
			!vault && !peerLabel.MatchString(service.LocalGroup) ||
			service.SSHHostUID == 0 && service.Port < 1024 && service.Port != 53 ||
			service.SSHHostUID != 0 && service.Port != 22 {
			return fmt.Errorf("invalid gateway service binding")
		}
		service.VaultLink = ""
		service.LocalGroup = ""
		service.SSHHostUID = 0
		if seen[service] {
			return fmt.Errorf("duplicate gateway service binding")
		}
		seen[service] = true
	}
	return nil
}

func ApplyGatewayServices(authority string, services []GatewayService, subnets []RoutedSubnet, snapshots []PolicySnapshot) ([]GatewayServicePermit, error) {
	if err := ValidateGatewayServices(authority, services); err != nil {
		return nil, err
	}
	var permits []GatewayServicePermit
	for _, service := range services {
		before := len(permits)
		for i := range snapshots {
			snapshot := &snapshots[i]
			if snapshot.VPCID != service.Client.VPC {
				continue
			}
			for j := range snapshot.Ports {
				port := &snapshot.Ports[j]
				project, uid, vault := service.vaultEndpoint()
				if port.ID != service.Client.VM || (!vault && !slices.Contains(port.Groups, service.LocalGroup)) {
					continue
				}
				if vault && snapshot.ProjectID != project {
					return nil, fmt.Errorf("wrong vault link owner")
				}
				if !vault {
					uid = service.SSHHostUID
				}
				subnet := findRoutedSubnet(service.Client.IP, subnets)
				if port.IPv4 != service.Client.IP.String() || port.MAC != service.Client.MAC ||
					subnet == nil || subnet.Bridge != service.Client.bridge() || subnet.VPCID != service.Client.VPC {
					return nil, fmt.Errorf("gateway service differs from the bound client lease")
				}
				gateway := subnet.Prefix.Addr().Next()
				host := []string{gateway.String() + "/32"}
				key := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", service.Client.VM, service.Port)))
				name := fmt.Sprintf("gw-%x", key[:16])
				group := securitygroup.Group{Name: name}
				for _, protocol := range gatewayProtocols(service.Port) {
					ingress := securitygroup.Rule{Protocol: protocol, SourcePort: service.Port, CIDRs: host}
					egress := securitygroup.Rule{Protocol: protocol, DestinationPort: service.Port, CIDRs: host}
					if uid != 0 {
						ingress, egress = egress, ingress
					}
					group.Ingress = append(group.Ingress, ingress)
					group.Egress = append(group.Egress, egress)
				}
				snapshot.Groups = append(slices.Clone(snapshot.Groups), group)
				port.Groups = append(slices.Clone(port.Groups), name)
				permits = append(permits, GatewayServicePermit{subnet.Bridge, service.Client.IP, gateway, service.Port, uid})
			}
		}
		// A stopped guest has no TAP. Keep the link dormant across cold boot.
		if service.VaultLink != "" && len(permits) > before+1 {
			return nil, fmt.Errorf("ambiguous vault link lease")
		}
	}
	return permits, nil
}

// ApplyProjectSSH is owner-only. Use a separate group per live TAP, including
// managed ports. A pre-existing CI path keeps its own host identity.
func ApplyProjectSSH(uid uint32, permits []GatewayServicePermit, subnets []RoutedSubnet, snapshots []PolicySnapshot) ([]GatewayServicePermit, error) {
	if uid == 0 {
		return permits, nil
	}
	for i := range snapshots {
		s := &snapshots[i]
		for j := range s.Ports {
			p := &s.Ports[j]
			addr, err := netip.ParseAddr(p.IPv4)
			subnet := findRoutedSubnet(addr, subnets)
			if err != nil || !addr.Is4() || subnet == nil || subnet.VPCID != s.VPCID || p.ID == "" || p.MAC == "" {
				return nil, fmt.Errorf("unbound project SSH lease")
			}
			gateway := subnet.Prefix.Addr().Next()
			permit := GatewayServicePermit{subnet.Bridge, addr, gateway, 22, uid}
			if slices.Contains(permits, permit) {
				continue
			}
			existing := slices.ContainsFunc(permits, func(v GatewayServicePermit) bool {
				return v.bridge == permit.bridge && v.client == addr && v.port == 22 && v.sshHostUID != 0
			})
			if !existing {
				id := sha256.Sum256([]byte("project-ssh/" + p.ID))
				name := fmt.Sprintf("gw-%x", id[:16])
				cidr := []string{gateway.String() + "/32"}
				s.Groups = append(slices.Clone(s.Groups), securitygroup.Group{Name: name, Ingress: []securitygroup.Rule{{Protocol: "tcp", DestinationPort: 22, CIDRs: cidr}}, Egress: []securitygroup.Rule{{Protocol: "tcp", SourcePort: 22, CIDRs: cidr}}})
				p.Groups = append(slices.Clone(p.Groups), name)
			}
			permits = append(permits, permit)
		}
	}
	return permits, nil
}
