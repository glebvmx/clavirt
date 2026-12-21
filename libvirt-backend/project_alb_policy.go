//go:build linux && libvirt

package libvirtbackend

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	"github.com/glebvmx/clavirt/internal/vpc"
)

type ProjectALBLAN struct {
	Interface                            string                   `json:"interface"`
	BinarySHA256                         string                   `json:"binary_sha256"`
	Clients                              netip.Prefix             `json:"clients"`
	Frontends                            []netip.Addr             `json:"frontends"`
	HostHTTPSFrontends                   []netip.Addr             `json:"host_https_frontends,omitempty"`
	PreviousHostHTTPS                    *[]netip.Addr            `json:"previous_host_https_frontends,omitempty"`
	InternalHTTPSClient                  *ProjectALBHTTPSClient   `json:"internal_https_client,omitempty"`
	InternalHTTPSClients                 []ProjectALBHTTPSClient  `json:"internal_https_clients,omitempty"`
	InternalFrontendHTTPSClients         []ProjectALBHTTPSClient  `json:"internal_frontend_https_clients,omitempty"`
	PreviousInternalFrontendHTTPSClients *[]ProjectALBHTTPSClient `json:"previous_internal_frontend_https_clients,omitempty"`
}

// ProjectALBHTTPSClient pins an internal VM to one ALB frontend.
type ProjectALBHTTPSClient struct {
	Frontend   netip.Addr `json:"frontend"`
	VMID       string     `json:"vm_id"`
	LocalGroup string     `json:"local_group,omitempty"`
}

func (lan *ProjectALBLAN) contains(ip netip.Addr) bool {
	if lan == nil {
		return false
	}
	for _, address := range lan.Frontends {
		if address == ip {
			return true
		}
	}
	return false
}

func (lan *ProjectALBLAN) validateHostHTTPS(frontends []netip.Addr) error {
	for i, frontend := range frontends {
		if !lan.contains(frontend) || slices.Contains(frontends[:i], frontend) {
			return fmt.Errorf("host HTTPS requires unique reserved ALB frontends")
		}
	}
	return nil
}

func (lan *ProjectALBLAN) httpsClients() []ProjectALBHTTPSClient {
	clients := append([]ProjectALBHTTPSClient(nil), lan.InternalHTTPSClients...)
	if lan.InternalHTTPSClient != nil {
		clients = append(clients, *lan.InternalHTTPSClient)
	}
	return clients
}

func applyProjectALBPolicy(lan *ProjectALBLAN, networks []store.ProjectNetwork, snapshots []vpc.PolicySnapshot) ([]vpc.LANIngress, error) {
	byVPC := make(map[string]*vpc.PolicySnapshot, len(snapshots))
	for i := range snapshots {
		byVPC[snapshots[i].VPCID] = &snapshots[i]
	}
	var ingress []vpc.LANIngress
	for _, network := range networks {
		for _, balancer := range network.ALBs {
			snapshot := byVPC[network.ID]
			if snapshot == nil || !lan.contains(balancer.Frontend) {
				return nil, fmt.Errorf("ALB publication differs from LAN or VPC authority")
			}
			var clientIDs, frontendClientIDs []string
			var frontendClients []netip.Addr
			for _, client := range lan.httpsClients() {
				if client.Frontend != balancer.Frontend {
					continue
				}
				if client.VMID == balancer.Spec.ProxyVMID {
					return nil, fmt.Errorf("ALB proxy cannot be its internal HTTPS client")
				}
				for _, port := range snapshot.Ports {
					if port.ID == client.VMID && (client.LocalGroup == "" || slices.Contains(port.Groups, client.LocalGroup)) {
						clientIDs = append(clientIDs, client.VMID)
						if slices.Contains(lan.InternalFrontendHTTPSClients, client) {
							ip, err := netip.ParseAddr(port.IPv4)
							if err != nil || !ip.Is4() {
								return nil, fmt.Errorf("internal ALB frontend client has no IPv4 binding")
							}
							frontendClientIDs = append(frontendClientIDs, client.VMID)
							frontendClients = append(frontendClients, ip)
						}
						break
					}
				}
			}
			groups, membership := projectALBGroups(balancer, lan.Clients.String(), clientIDs, frontendClientIDs)
			snapshot.Groups = append(append([]securitygroup.Group(nil), snapshot.Groups...), groups...)
			for i := range snapshot.Ports {
				port := &snapshot.Ports[i]
				port.Groups = append(append([]string(nil), port.Groups...), membership[port.ID]...)
			}
			ingress = append(ingress, vpc.LANIngress{
				Interface: lan.Interface, Clients: lan.Clients, Frontend: balancer.Frontend, Proxy: balancer.Resolved.ListenIP,
				HostHTTPS:            slices.Contains(lan.HostHTTPSFrontends, balancer.Frontend),
				FrontendHTTPSClients: frontendClients,
			})
		}
	}
	return ingress, nil
}

func projectALBGroups(balancer store.ProjectALB, clientCIDR string, internalClientIDs, frontendClientIDs []string) ([]securitygroup.Group, map[string][]string) {
	proxyName := projectALBGroupName(balancer.ID, balancer.Spec.ProxyVMID)
	proxy := securitygroup.Group{Name: proxyName}
	members := map[string][]string{balancer.Spec.ProxyVMID: {proxyName}}
	targets := make(map[string]map[uint16]struct{})
	add := func(t store.ProjectALBTarget) {
		if targets[t.VMID] == nil {
			targets[t.VMID] = make(map[uint16]struct{})
		}
		targets[t.VMID][t.Port] = struct{}{}
	}
	add(balancer.Spec.GitSSH)
	for _, route := range balancer.Spec.HTTPRoutes {
		for _, target := range route.Targets {
			add(target)
		}
	}
	for _, port := range []uint16{80, 443, 2222} {
		proxy.Ingress = append(proxy.Ingress, securitygroup.Rule{Protocol: "tcp", DestinationPort: port, CIDRs: []string{clientCIDR}})
		proxy.Egress = append(proxy.Egress, securitygroup.Rule{Protocol: "tcp", SourcePort: port, CIDRs: []string{clientCIDR}})
	}
	vmIDs := make([]string, 0, len(targets))
	for id := range targets {
		vmIDs = append(vmIDs, id)
	}
	sort.Strings(vmIDs)
	groups := make([]securitygroup.Group, 0, len(vmIDs)+1)
	for _, id := range vmIDs {
		name := projectALBGroupName(balancer.ID, id)
		target := securitygroup.Group{Name: name}
		members[id] = []string{name}
		ports := make([]int, 0, len(targets[id]))
		for port := range targets[id] {
			ports = append(ports, int(port))
		}
		sort.Ints(ports)
		for _, v := range ports {
			port := uint16(v)
			proxy.Egress = append(proxy.Egress, securitygroup.Rule{Protocol: "tcp", DestinationPort: port, Groups: []string{name}})
			proxy.Ingress = append(proxy.Ingress, securitygroup.Rule{Protocol: "tcp", SourcePort: port, Groups: []string{name}})
			target.Ingress = append(target.Ingress, securitygroup.Rule{Protocol: "tcp", DestinationPort: port, Groups: []string{proxyName}})
			target.Egress = append(target.Egress, securitygroup.Rule{Protocol: "tcp", SourcePort: port, Groups: []string{proxyName}})
		}
		groups = append(groups, target)
	}
	for _, internalClientID := range internalClientIDs {
		client := securitygroup.Group{Name: projectALBGroupName(balancer.ID, "https-client-"+internalClientID)}
		proxy.Ingress = append(proxy.Ingress, securitygroup.Rule{Protocol: "tcp", DestinationPort: 443, Groups: []string{client.Name}})
		proxy.Egress = append(proxy.Egress, securitygroup.Rule{Protocol: "tcp", SourcePort: 443, Groups: []string{client.Name}})
		client.Ingress = []securitygroup.Rule{{Protocol: "tcp", SourcePort: 443, Groups: []string{proxyName}}}
		client.Egress = []securitygroup.Rule{{Protocol: "tcp", DestinationPort: 443, Groups: []string{proxyName}}}
		if slices.Contains(frontendClientIDs, internalClientID) {
			frontend := []string{balancer.Frontend.String() + "/32"}
			client.Ingress = append(client.Ingress, securitygroup.Rule{Protocol: "tcp", SourcePort: 443, CIDRs: frontend})
			client.Egress = append(client.Egress, securitygroup.Rule{Protocol: "tcp", DestinationPort: 443, CIDRs: frontend})
		}
		members[internalClientID] = append(members[internalClientID], client.Name)
		groups = append(groups, client)
	}
	return append(groups, proxy), members
}

func projectALBGroupName(albID, vmID string) string {
	sum := sha256.Sum256([]byte(albID + "\x00" + vmID))
	return fmt.Sprintf("alb-%x", sum[:16])
}

func (n *ProjectNetworkRuntime) ConfigureALBPeer(p vpc.ALBPeer) error {
	if n.albPeer != nil || p.SSH == 0 || p.Proxy.Authority == n.profile.Authority() && n.albLAN == nil {
		return fmt.Errorf("shared ALB requires its existing node profile")
	}
	if err := n.journal.ConfigureALBPeer(p); err != nil {
		return err
	}
	n.albPeer = &p
	return nil
}

// ConfigureALBHTTPPeer adds a pinned HTTP-only export without changing the legacy Git peer.
func (n *ProjectNetworkRuntime) ConfigureALBHTTPPeer(p vpc.ALBPeer) error {
	if p.SSH != 0 || len(n.albHTTPPeers) >= 7 || p.Proxy.Authority == n.profile.Authority() && n.albLAN == nil {
		return fmt.Errorf("invalid HTTP-only ALB peer")
	}
	if err := n.journal.ConfigureALBPeer(p); err != nil {
		return err
	}
	n.albHTTPPeers = append(n.albHTTPPeers, p)
	return nil
}

func projectALBPeerForward(peer vpc.ALBPeer, authority string, networks []store.ProjectNetwork, snapshots []vpc.PolicySnapshot) (*vpc.ALBPeerForward, error) {
	local, remote := peer.Proxy, peer.Backend
	consumer := authority == peer.Proxy.Authority
	var ports []uint16
	if consumer {
		ports = sharedALBPorts(networks, peer)
	} else {
		local, remote = remote, local
		ports = []uint16{peer.HTTP}
		if peer.SSH != 0 {
			ports = append(ports, peer.SSH)
		}
	}
	if len(ports) == 0 {
		return nil, nil
	}
	for i := range snapshots {
		snap := &snapshots[i]
		if snap.VPCID != local.VPC {
			continue
		}
		for j := range snap.Ports {
			port := &snap.Ports[j]
			if port.ID != local.VM {
				continue
			}
			if port.IPv4 != local.IP.String() || port.MAC != local.MAC {
				return nil, fmt.Errorf("shared ALB lease differs from the bound TAP")
			}
			if !consumer && !slices.Contains(port.Groups, peer.ExportGroup) {
				return nil, nil
			}
			name := "peer-" + local.VM
			if peer.SSH == 0 {
				name += "-" + remote.VM
			}
			group := securitygroup.Group{Name: projectALBGroupName(peer.ALB, name)}
			cidr := []string{remote.IP.String() + "/32"}
			for _, p := range ports {
				in := securitygroup.Rule{Protocol: "tcp", SourcePort: p, CIDRs: cidr}
				out := securitygroup.Rule{Protocol: "tcp", DestinationPort: p, CIDRs: cidr}
				if !consumer {
					in, out = out, in
				}
				group.Ingress = append(group.Ingress, in)
				group.Egress = append(group.Egress, out)
			}
			snap.Groups = append(append([]securitygroup.Group(nil), snap.Groups...), group)
			port.Groups = append(append([]string(nil), port.Groups...), group.Name)
			return &vpc.ALBPeerForward{Peer: peer, LocalAuthority: authority, Ports: ports}, nil
		}
	}
	return nil, nil
}

// The importer projects only the ports actually selected in the committed ALB.
func sharedALBPorts(networks []store.ProjectNetwork, peer vpc.ALBPeer) []uint16 {
	for _, network := range networks {
		if network.ID != peer.Proxy.VPC {
			continue
		}
		for _, lb := range network.ALBs {
			if lb.ID != peer.ALB || lb.Spec.ProxyVMID != peer.Proxy.VM {
				continue
			}
			var ports []uint16
			if peer.SSH != 0 && lb.Spec.GitSSH == (store.ProjectALBTarget{VMID: peer.Backend.VM, Port: peer.SSH}) {
				ports = append(ports, peer.SSH)
			}
			for _, r := range lb.Spec.HTTPRoutes {
				_, approvedHTTPS := peer.HTTPSCertificate(r.Hostname)
				if approvedHTTPS && slices.Contains(r.Targets, store.ProjectALBTarget{VMID: peer.Backend.VM, Port: peer.HTTP}) {
					return append(ports, peer.HTTP)
				}
			}
			return ports
		}
	}
	return nil
}
