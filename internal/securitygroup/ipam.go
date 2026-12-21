package securitygroup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// IPReservationRequest carries no address or network authority. The server must
// provide an exact static grant separately. This profile is not a DHCP allocator.
type IPReservationRequest struct {
	VMID    string `json:"vm_id"`
	Version int    `json:"expected_version"`
	Token   string `json:"client_token"`
}

type IPGrant struct {
	VMID    string `json:"vm_id"`
	UUID    string `json:"uuid"`
	NodeID  string `json:"node_id"`
	MAC     string `json:"mac"`
	Network string `json:"network"`
	IPv4    string `json:"ipv4"`
	CIDR    string `json:"cidr"`
}

var ipUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var ipID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
var ipNetwork = regexp.MustCompile(`^(bridge|network):[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func (r IPReservationRequest) Validate() error {
	if !ipID.MatchString(r.VMID) || r.Version < 1 || len(r.Token) < 1 || len(r.Token) > 256 || strings.TrimSpace(r.Token) != r.Token {
		return fmt.Errorf("VM, positive version and bounded client_token required")
	}
	return nil
}

// Validate returns the canonical authority digest. A private server profile must
// separately establish that this assignment is reserved outside Clavirt (no
// DHCP/ARP discovery is treated as proof of ownership here).
func (g IPGrant) Validate() (string, error) {
	mac, e := net.ParseMAC(g.MAC)
	ip, ie := netip.ParseAddr(g.IPv4)
	prefix, pe := netip.ParsePrefix(g.CIDR)
	if !ipID.MatchString(g.VMID) || !ipID.MatchString(g.NodeID) || !ipUUID.MatchString(g.UUID) || !ipNetwork.MatchString(g.Network) || e != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != g.MAC || g.MAC == "00:00:00:00:00:00" || ie != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.String() != g.IPv4 || pe != nil || !prefix.Addr().Is4() || prefix.Bits() < 1 || prefix.Bits() > 30 || prefix != prefix.Masked() || prefix.String() != g.CIDR || !prefix.Contains(ip) {
		return "", fmt.Errorf("exact canonical static IPv4/MAC/network/VM/node grant required")
	}
	octets := ip.As4()
	mask := uint32(0xffffffff) >> uint(prefix.Bits())
	host := (uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])) & mask
	if host == 0 || host == mask {
		return "", fmt.Errorf("network and broadcast addresses cannot be reserved")
	}
	raw, _ := json.Marshal(g)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateIPGrants refuses duplicate owners as well as duplicate addresses;
// grants cover one local node and at most the same 64 ports as the SG profile.
func ValidateIPGrants(gs []IPGrant) error {
	if len(gs) == 0 || len(gs) > 64 {
		return fmt.Errorf("1..64 static grants required")
	}
	ids, uuids, macs, ips := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	node := gs[0].NodeID
	for _, g := range gs {
		if _, err := g.Validate(); err != nil {
			return err
		}
		if g.NodeID != node || ids[g.VMID] || uuids[g.UUID] || macs[g.MAC] || ips[g.IPv4] {
			return fmt.Errorf("duplicate or foreign-node static grant")
		}
		ids[g.VMID], uuids[g.UUID], macs[g.MAC], ips[g.IPv4] = true, true, true, true
	}
	return nil
}
