package vpc

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/glebvmx/clavirt/internal/securitygroup"
)

const PostgreSQLBackupGroup = "backup-repository"
const PostgreSQLBackupPort = 2222

// GroupConfig contains only logical policy. Addresses and devices come from
// the VM lease and the native reader, never from the request.
type GroupConfig struct {
	Groups  []securitygroup.Group `json:"groups"`
	Members []GroupMember         `json:"members"`
}

type GroupMember struct {
	VMID   string   `json:"vm_id"`
	Groups []string `json:"groups"`
}

// PostgreSQLBackupAddress recognizes a single SFTP peer and its reply rule.
// The node independently checks the address against its owner-only profile.
func PostgreSQLBackupAddress(groups []securitygroup.Group) netip.Addr {
	for _, group := range groups {
		if group.Name != PostgreSQLBackupGroup {
			continue
		}
		if len(group.Ingress) != 1 || len(group.Egress) != 1 {
			break
		}
		in, out := group.Ingress[0], group.Egress[0]
		if in.Protocol != "tcp" || out.Protocol != "tcp" || in.SourcePort != PostgreSQLBackupPort ||
			out.DestinationPort != PostgreSQLBackupPort || in.DestinationPort != 0 || out.SourcePort != 0 ||
			len(in.Groups) != 0 || len(out.Groups) != 0 || len(in.CIDRs) != 1 || len(out.CIDRs) != 1 || in.CIDRs[0] != out.CIDRs[0] {
			break
		}
		prefix, err := netip.ParsePrefix(in.CIDRs[0])
		if err == nil && prefix.Bits() == 32 && prefix.Addr().Is4() && prefix.Addr().IsPrivate() {
			return prefix.Addr()
		}
		break
	}
	return netip.Addr{}
}

func NormalizeGroupConfig(input GroupConfig) (*GroupConfig, error) {
	if len(input.Members) > 64 {
		return nil, fmt.Errorf("too many VPC group members")
	}
	groups, err := securitygroup.NormalizeGroups(input.Groups)
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(groups))
	for _, group := range groups {
		known[group.Name] = true
	}
	result := &GroupConfig{Groups: groups, Members: make([]GroupMember, 0, len(input.Members))}
	seen := make(map[string]bool, len(input.Members))
	for _, member := range input.Members {
		if member.VMID == "" || seen[member.VMID] || len(member.Groups) == 0 || len(member.Groups) > len(groups) {
			return nil, fmt.Errorf("VPC members require a unique VM and assigned groups")
		}
		seen[member.VMID] = true
		assigned := append([]string(nil), member.Groups...)
		sort.Strings(assigned)
		for i, id := range assigned {
			if !known[id] || i > 0 && assigned[i-1] == id {
				return nil, fmt.Errorf("VPC group assignment is unknown or repeated")
			}
		}
		result.Members = append(result.Members, GroupMember{VMID: member.VMID, Groups: assigned})
	}
	sort.Slice(result.Members, func(i, j int) bool { return result.Members[i].VMID < result.Members[j].VMID })
	return result, nil
}
