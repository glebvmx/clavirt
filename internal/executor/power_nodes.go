package executor

import (
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
)

// PowerNode is acquired from operator configuration, never from a request URL.
// Release closes a per-operation connection after confirm/commit or refusal.
type PowerNode struct {
	NodeID   string
	HostUUID string
	Runtime  host.Runtime
	Release  func()
}

type PowerNodeResolver func(nodeID string) (PowerNode, error)

func (e *Executor) acquirePowerNode(vm domain.VmRecord) (PowerNode, error) {
	var node PowerNode
	if e.PowerNodes != nil {
		if vm.NodeID == "" {
			return node, migrationOwnershipError("power requires explicit VM node ownership")
		}
		if c := e.ColdMigrateNodes; c != nil && vm.NodeID != c.Source.ID && vm.NodeID != c.Destination.ID {
			return node, migrationOwnershipError("power node is not configured")
		}
		var err error
		node, err = e.PowerNodes(vm.NodeID)
		if err != nil {
			if node.Release != nil {
				node.Release()
			}
			return PowerNode{}, &policy.Error{Code: domain.CodeUnknownState, Message: "power node unavailable"}
		}
		id, identityErr := ParseAllowHostMutateUUID(node.HostUUID)
		valid := node.Runtime != nil && node.NodeID == vm.NodeID && identityErr == nil && id == node.HostUUID && id != "00000000-0000-0000-0000-000000000000"
		if e.ColdMigrateNodes != nil {
			c := e.ColdMigrateNodes
			want := ""
			if vm.NodeID == c.Source.ID {
				want = c.Source.HostUUID
			}
			if vm.NodeID == c.Destination.ID {
				want = c.Destination.HostUUID
			}
			valid = valid && want != "" && node.HostUUID == want
		}
		if !valid {
			if node.Release != nil {
				node.Release()
			}
			return PowerNode{}, migrationOwnershipError("power backend does not match VM node identity")
		}
		return node, nil
	}
	// A configured two-node daemon cannot silently fall back to its local host.
	if e.ColdMigrateNodes != nil || (vm.NodeID != "" && (e.ImportSource == nil || e.ImportSource.NodeID != vm.NodeID)) {
		return node, migrationOwnershipError("power VM belongs to an unavailable node")
	}
	if e.Host == nil {
		return node, &policy.Error{Code: domain.CodePolicyDeny, Message: "host runtime required; refusing journal-only power"}
	}
	node = PowerNode{NodeID: vm.NodeID, Runtime: e.Host}
	if vm.SubnetID != "" {
		node.HostUUID = e.Store.ProjectHostUUID()
	}
	return node, nil
}

func (n PowerNode) release() {
	if n.Release != nil {
		n.Release()
	}
}
