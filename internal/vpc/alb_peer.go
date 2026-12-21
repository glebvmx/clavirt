package vpc

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// Both node-owned profiles pin the same two leases. Each project only compiles
// its own half while the local, authorized TAP is present.
type ALBPeerVM struct {
	Authority string     `json:"authority"`
	VPC       string     `json:"vpc_id"`
	Subnet    string     `json:"subnet_id"`
	VM        string     `json:"vm_id"`
	IP        netip.Addr `json:"ip"`
	MAC       string     `json:"mac"`
}

type ALBPeer struct {
	ALB         string             `json:"alb_id"`
	Hostname    string             `json:"hostname"`
	Certificate string             `json:"certificate_ref"`
	ExportGroup string             `json:"export_group"`
	HTTP        uint16             `json:"http_port"`
	SSH         uint16             `json:"ssh_port"`
	Proxy       ALBPeerVM          `json:"proxy"`
	Backend     ALBPeerVM          `json:"backend"`
	HTTPSAlias  *ALBPeerHTTPSAlias `json:"https_alias,omitempty"`
}

type ALBPeerHTTPSAlias struct {
	Hostname    string `json:"hostname"`
	Certificate string `json:"certificate_ref"`
}

var peerNetwork = regexp.MustCompile(`^net-[0-9a-f]{32}$`)
var peerVM = regexp.MustCompile(`^vm-[1-9][0-9]{9,23}$`)
var peerALB = regexp.MustCompile(`^alb-[0-9a-f]{32}$`)
var peerLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (vm ALBPeerVM) valid() bool {
	mac, err := net.ParseMAC(vm.MAC)
	return err == nil && len(mac) == 6 && mac[0]&1 == 0 && mac.String() == vm.MAC &&
		routeSeal.MatchString(vm.Authority) && peerNetwork.MatchString(vm.VPC) && peerNetwork.MatchString(vm.Subnet) &&
		vm.VPC != vm.Subnet && peerVM.MatchString(vm.VM) && vm.IP.Is4() && vm.IP.IsPrivate()
}

func (p ALBPeer) Validate(authority string) error {
	if !p.Proxy.valid() || !p.Backend.valid() || !peerALB.MatchString(p.ALB) ||
		authority != p.Proxy.Authority && authority != p.Backend.Authority ||
		p.Proxy.Authority == p.Backend.Authority || p.Proxy.VPC == p.Backend.VPC || p.Proxy.Subnet == p.Backend.Subnet ||
		p.Proxy.VM == p.Backend.VM || p.Proxy.IP == p.Backend.IP || p.Proxy.MAC == p.Backend.MAC ||
		!peerLabel.MatchString(p.Certificate) || !peerLabel.MatchString(p.ExportGroup) ||
		p.HTTP == 0 || p.HTTP == p.SSH || !validPeerHostname(p.Hostname) {
		return fmt.Errorf("invalid shared ALB peer binding")
	}
	if alias := p.HTTPSAlias; alias != nil && (alias.Hostname == p.Hostname ||
		!validPeerHostname(alias.Hostname) || !peerLabel.MatchString(alias.Certificate)) {
		return fmt.Errorf("invalid shared ALB peer HTTPS alias")
	}
	return nil
}

func validPeerHostname(hostname string) bool {
	labels := strings.Split(hostname, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !peerLabel.MatchString(label) {
			return false
		}
	}
	return len(hostname) <= 253
}

func (p ALBPeer) HTTPSCertificate(hostname string) (string, bool) {
	if hostname == p.Hostname {
		return p.Certificate, true
	}
	if alias := p.HTTPSAlias; alias != nil && hostname == alias.Hostname {
		return alias.Certificate, true
	}
	return "", false
}

func (vm ALBPeerVM) bridge() string { return "cv" + vm.Subnet[4:17] }

// ALBPeerForward is emitted separately by each owning project's writer.
// A reply is permitted only for a connection already established by the proxy.
type ALBPeerForward struct {
	Peer           ALBPeer
	LocalAuthority string
	Ports          []uint16
}

func (f ALBPeerForward) render(out *bytes.Buffer, subnets []RoutedSubnet) error {
	p := f.Peer
	if err := p.Validate(f.LocalAuthority); err != nil {
		return err
	}
	local, remote := p.Proxy, p.Backend
	if f.LocalAuthority == p.Backend.Authority {
		local, remote = remote, local
	}
	source := findRoutedSubnet(local.IP, subnets)
	if source == nil || source.VPCID != local.VPC || source.Bridge != local.bridge() || findRoutedSubnet(remote.IP, subnets) != nil || p.Proxy.bridge() == p.Backend.bridge() {
		return fmt.Errorf("shared ALB lease differs from the VPC route owner")
	}
	for _, port := range f.Ports {
		if port == 0 || port != p.HTTP && port != p.SSH {
			return fmt.Errorf("port outside shared ALB export")
		}
		fmt.Fprintf(out, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp dport %d ct state 0x2,0x8 accept\n", p.Proxy.bridge(), p.Backend.bridge(), p.Proxy.IP, p.Backend.IP, port)
		fmt.Fprintf(out, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp sport %d ct state 0x2 accept\n", p.Backend.bridge(), p.Proxy.bridge(), p.Backend.IP, p.Proxy.IP, port)
	}
	return nil
}
