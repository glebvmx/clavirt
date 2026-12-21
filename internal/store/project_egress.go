package store

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/vpc"
)

type EgressChange struct {
	Resource vpc.EgressResource `json:"resource"`
	Delete   bool               `json:"delete,omitempty"`
}

// The object revision is independent of sibling resources. A single network
// writer still publishes the whole VPC including legacy groups, ALBs and PG.
func (s *Store) prepareEgressLocked(req ProjectNetworkRequest, token string, state map[string]ProjectNetwork) (ProjectNetworkPlan, error) {
	var plan ProjectNetworkPlan
	change := req.Egress
	r := change.Resource
	before, ok := state[req.ID]
	if !ok || before.VPCID != "" || r.VPCID != req.ID {
		return plan, sgError(domain.CodeNotFound, "parent VPC required")
	}
	if req.Delete || req.Name != "" || req.CIDR != "" || req.VPCID != "" || req.ALB != nil || req.PostgreSQL != nil || req.SecurityGroups != nil || req.ManagedPostgreSQLOperationID != "" || r.Version != 0 {
		return plan, sgError(domain.CodeUsage, "separate egress change required")
	}
	if r.Kind != vpc.NATGateway && r.Kind != vpc.EgressGroup {
		return plan, sgError(domain.CodeUsage, "unknown egress kind")
	}
	after := before
	after.Version++
	after.EgressResources = slices.Clone(before.EgressResources)
	if r.ID == "" {
		if change.Delete || req.ExpectedVersion != 0 {
			return plan, sgError(domain.CodeUsage, "create requires version zero")
		}
		sum := sha256.Sum256([]byte(r.Kind + "\x00" + token))
		r.ID = fmt.Sprintf("out-%x", sum[:16])
		r.Version = 1
		after.EgressResources = append(after.EgressResources, r)
	} else {
		idx := slices.IndexFunc(before.EgressResources, func(x vpc.EgressResource) bool { return x.Kind == r.Kind && x.ID == r.ID })
		if idx < 0 {
			return plan, sgError(domain.CodeNotFound, "egress object not found")
		}
		if req.ExpectedVersion != before.EgressResources[idx].Version {
			return plan, sgError(domain.CodeOCC, "egress object version changed")
		}
		r.Version = req.ExpectedVersion + 1
		if change.Delete {
			if r.Name != "" || len(r.SubnetIDs)+len(r.VMIDs)+len(r.PeerVMIDs)+len(r.Egress) != 0 {
				return plan, sgError(domain.CodeUsage, "unexpected delete fields")
			}
			after.EgressResources = slices.Delete(after.EgressResources, idx, idx+1)
			if len(after.EgressResources) == 0 {
				after.EgressResources = nil
			}
		} else {
			after.EgressResources[idx] = r
		}
	}
	if !change.Delete {
		if err := s.validateEgressLocked(after, r, state); err != nil {
			return plan, err
		}
	}
	return ProjectNetworkPlan{Before: &before, After: &after}, nil
}

func (s *Store) validateEgressLocked(network ProjectNetwork, r vpc.EgressResource, state map[string]ProjectNetwork) error {
	if len(network.EgressResources) > 32 {
		return sgError(domain.CodeConflict, "excessive egress resources")
	}
	if !projectID.MatchString(r.Name) || len(r.Name) > 63 {
		return sgError(domain.CodeUsage, "invalid egress name")
	}
	for _, x := range network.EgressResources {
		if x.ID != r.ID && (x.Name == r.Name || x.Kind == vpc.NATGateway && r.Kind == vpc.NATGateway) {
			return sgError(domain.CodeConflict, "duplicate gateway or name")
		}
	}
	if r.Kind == vpc.NATGateway {
		if len(r.SubnetIDs) == 0 || len(r.VMIDs)+len(r.PeerVMIDs)+len(r.Egress) != 0 {
			return sgError(domain.CodeUsage, "gateway requires only subnet IDs")
		}
		seen := map[string]bool{}
		for _, id := range r.SubnetIDs {
			if state[id].VPCID != network.ID || seen[id] {
				return sgError(domain.CodeOwnership, "subnet must be unique and in this VPC")
			}
			seen[id] = true
		}
		return nil
	}
	if len(r.SubnetIDs) != 0 || len(r.VMIDs) == 0 || len(r.VMIDs)+len(r.PeerVMIDs) > 64 || len(r.Egress) == 0 || len(r.Egress) > 32 {
		return sgError(domain.CodeUsage, "expected group members and rules")
	}
	seen := map[string]bool{}
	for _, rule := range r.Egress {
		validTarget := rule.Target == "internet" || rule.Target == "dns"
		if len(r.PeerVMIDs) > 0 {
			validTarget = rule.Target == "peer" && rule.Protocol == "tcp"
		}
		if !validTarget || (rule.Protocol != "tcp" && rule.Protocol != "udp") || len(rule.Ports) == 0 || len(rule.Ports) > 32 {
			return sgError(domain.CodeUsage, "unsupported egress rule")
		}
		for _, port := range rule.Ports {
			id := fmt.Sprintf("%s/%s/%d", rule.Target, rule.Protocol, port)
			if port == 0 || seen[id] || rule.Target == "dns" && port != 53 {
				return sgError(domain.CodeUsage, "invalid or duplicate service port")
			}
			seen[id] = true
		}
	}
	members := vpc.GroupConfig{}
	for _, id := range slices.Concat(r.VMIDs, r.PeerVMIDs) {
		if seen[id] || !strings.HasPrefix(id, "vm-") {
			return sgError(domain.CodeUsage, "invalid group member")
		}
		seen[id] = true
		members.Members = append(members.Members, vpc.GroupMember{VMID: id})
	}
	for _, cluster := range network.PostgreSQL {
		for _, m := range members.Members {
			if cluster.usesVM(m.VMID) {
				return sgError(domain.CodeConflict, "PostgreSQL ports cannot join general-purpose groups")
			}
		}
	}
	if albProxyAssignedGroups(network) {
		return sgError(domain.CodeConflict, "ALB cannot join an egress group")
	}
	return s.checkVPCGroupMembersLocked(network.ID, &members, state)
}
