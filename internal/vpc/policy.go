package vpc

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"

	"github.com/glebvmx/clavirt/internal/securitygroup"
)

// PolicySnapshot is the complete set of groups and bound ports for one VPC.
// Names and references in the I03 inputs carry the original VPC-local group IDs.
type PolicySnapshot struct {
	ProjectID string
	VPCID     string
	Groups    []securitygroup.Group
	Ports     []securitygroup.Port
}

// CompileNodePolicy feeds the I03 compiler the legacy bindings and every VPC
// snapshot for the node. Resolve references before merging the scopes.
func CompileNodePolicy(legacy securitygroup.Policy, networks []PolicySnapshot) (securitygroup.Plan, error) {
	emptyLegacy := legacy.Profile == "" && len(legacy.Groups) == 0 && len(legacy.Ports) == 0
	if legacy.Profile != securitygroup.Profile && !emptyLegacy {
		return securitygroup.Plan{}, fmt.Errorf("unsupported legacy security group profile")
	}
	policy := securitygroup.Policy{Profile: securitygroup.Profile}
	legacyIDs := make(map[string]string, len(legacy.Groups))
	for _, group := range legacy.Groups {
		legacyIDs[group.Name] = group.Name
	}
	if err := appendPolicy(&policy, legacy.Groups, legacy.Ports, legacyIDs); err != nil {
		return securitygroup.Plan{}, err
	}
	scopes := make(map[[2]string]bool, len(networks))
	for _, network := range networks {
		scope := [2]string{network.ProjectID, network.VPCID}
		if scope[0] == "" || scope[1] == "" || scopes[scope] {
			return securitygroup.Plan{}, fmt.Errorf("missing or duplicate VPC policy scope")
		}
		scopes[scope] = true
		groups := make(map[string]string, len(network.Groups))
		for _, group := range network.Groups {
			if group.Name == "" || groups[group.Name] != "" {
				return securitygroup.Plan{}, fmt.Errorf("missing or duplicate VPC security group ID")
			}
			key, _ := json.Marshal([3]string{scope[0], scope[1], group.Name})
			sum := sha256.Sum256(key)
			groups[group.Name] = "vpc-" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
		}
		if err := appendPolicy(&policy, network.Groups, network.Ports, groups); err != nil {
			return securitygroup.Plan{}, err
		}
	}
	return securitygroup.Compile(policy)
}

func appendPolicy(policy *securitygroup.Policy, groups []securitygroup.Group, ports []securitygroup.Port, names map[string]string) error {
	for _, group := range groups {
		ingress, err := resolveRules(group.Ingress, names)
		if err != nil {
			return err
		}
		egress, err := resolveRules(group.Egress, names)
		if err != nil {
			return err
		}
		policy.Groups = append(policy.Groups, securitygroup.Group{
			Name: names[group.Name], Ingress: ingress, Egress: egress,
		})
	}
	for _, port := range ports {
		resolved, err := resolveGroups(port.Groups, names)
		if err != nil {
			return err
		}
		port.Groups = resolved
		policy.Ports = append(policy.Ports, port)
	}
	return nil
}

func resolveGroups(ids []string, groups map[string]string) ([]string, error) {
	resolved := make([]string, len(ids))
	for i, id := range ids {
		name, found := groups[id]
		if !found {
			return nil, fmt.Errorf("security group %q is outside its policy scope", id)
		}
		resolved[i] = name
	}
	return resolved, nil
}

func resolveRules(input []securitygroup.Rule, groups map[string]string) ([]securitygroup.Rule, error) {
	resolved := make([]securitygroup.Rule, 0, len(input))
	for _, rule := range input {
		var err error
		rule.Groups, err = resolveGroups(rule.Groups, groups)
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, rule)
	}
	return resolved, nil
}
