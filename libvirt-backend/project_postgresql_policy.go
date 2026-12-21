//go:build linux && libvirt

package libvirtbackend

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	"github.com/glebvmx/clavirt/internal/vpc"
)

func applyProjectPostgreSQLPolicy(enabled bool, repository netip.Addr, networks []store.ProjectNetwork, snapshots []vpc.PolicySnapshot) ([]vpc.PostgreSQLRoute, error) {
	byVPC := make(map[string]*vpc.PolicySnapshot, len(snapshots))
	for i := range snapshots {
		byVPC[snapshots[i].VPCID] = &snapshots[i]
	}
	var routes []vpc.PostgreSQLRoute
	for _, network := range networks {
		for _, cluster := range network.PostgreSQL {
			snapshot := byVPC[network.ID]
			if !enabled || snapshot == nil || network.ID != cluster.Spec.VPCID {
				return nil, fmt.Errorf("PostgreSQL publication differs from its project authority")
			}
			backupAllowed := false
			if cfg := network.SecurityGroups; cfg != nil {
				if repository.IsValid() && cluster.ManagedOperationID != "" && vpc.PostgreSQLBackupAddress(cfg.Groups) == repository {
					database := projectSubnetByID(networks, cluster.Spec.DBSubnetID)
					prefix, err := netip.ParsePrefix(database.CIDR)
					backupAllowed = err == nil && database.VPCID == network.ID && prefix.Contains(repository) &&
						prefix.Contains(repository.Next()) && repository != prefix.Addr() && repository != prefix.Addr().Next() &&
						repository != cluster.PrimaryIP && repository != cluster.StandbyIP
				}
				for _, member := range cfg.Members {
					if (member.VMID == cluster.Spec.PrimaryVMID || member.VMID == cluster.Spec.StandbyVMID) &&
						(!backupAllowed || len(member.Groups) != 1 || member.Groups[0] != vpc.PostgreSQLBackupGroup) {
						return nil, fmt.Errorf("PostgreSQL member requires its pinned backup peer")
					}
				}
			}
			route, err := addProjectPostgreSQLPolicy(snapshot, cluster, backupAllowed)
			if err != nil {
				return nil, err
			}
			routes = append(routes, route)
		}
	}
	return routes, nil
}

func addProjectPostgreSQLPolicy(snapshot *vpc.PolicySnapshot, cluster store.ProjectPostgreSQL, backupAllowed bool) (vpc.PostgreSQLRoute, error) {
	spec := cluster.Spec
	route := vpc.PostgreSQLRoute{VPCID: spec.VPCID, WriteIP: spec.WriteIP, Primary: cluster.PrimaryIP,
		MultipleAppsSubnets: cluster.AdditionalDatabase != nil || len(cluster.Databases) != 0}
	appGroups := cluster.AppGroupSubnets()
	appsName, primaryName, standbyName := cluster.ID+"-apps", cluster.ID+"-primary", cluster.ID+"-standby"
	vip := []string{netip.PrefixFrom(spec.WriteIP, 32).String()}
	apps := securitygroup.Group{Name: appsName,
		Ingress: []securitygroup.Rule{{Protocol: "tcp", SourcePort: 5432, CIDRs: vip}},
		Egress:  []securitygroup.Rule{{Protocol: "tcp", DestinationPort: 5432, CIDRs: vip}}}
	primaryPeers := []string{appsName}
	if !cluster.StandbyRetired {
		primaryPeers = append(primaryPeers, standbyName)
	}
	primary := securitygroup.Group{Name: primaryName,
		Ingress: []securitygroup.Rule{{Protocol: "tcp", DestinationPort: 5432, Groups: primaryPeers}},
		Egress:  []securitygroup.Rule{{Protocol: "tcp", SourcePort: 5432, Groups: primaryPeers}}}
	standby := securitygroup.Group{Name: standbyName,
		Ingress: []securitygroup.Rule{{Protocol: "tcp", SourcePort: 5432, Groups: []string{primaryName}}},
		Egress:  []securitygroup.Rule{{Protocol: "tcp", DestinationPort: 5432, Groups: []string{primaryName}}}}
	snapshot.Groups = append(slices.Clone(snapshot.Groups), apps, primary)
	if !cluster.StandbyRetired {
		snapshot.Groups = append(snapshot.Groups, standby)
	}
	for i := range snapshot.Ports {
		port := &snapshot.Ports[i]
		validMemberGroups := len(port.Groups) == 0 || backupAllowed && len(port.Groups) == 1 && port.Groups[0] == vpc.PostgreSQLBackupGroup
		switch port.ID {
		case spec.PrimaryVMID:
			if !validMemberGroups || port.IPv4 != cluster.PrimaryIP.String() {
				return route, fmt.Errorf("PostgreSQL primary policy or address differs")
			}
			port.Groups = append(append([]string(nil), port.Groups...), primaryName)
		case spec.StandbyVMID:
			if cluster.StandbyRetired {
				return route, fmt.Errorf("retired PostgreSQL standby has an active TAP")
			}
			if !validMemberGroups || port.IPv4 != cluster.StandbyIP.String() {
				return route, fmt.Errorf("PostgreSQL standby policy or address differs")
			}
			port.Groups = append(append([]string(nil), port.Groups...), standbyName)
		default:
			if slices.ContainsFunc(port.Groups, func(group string) bool { return appGroups[group] != "" }) {
				address, err := netip.ParseAddr(port.IPv4)
				if err != nil {
					return route, fmt.Errorf("invalid PostgreSQL apps address")
				}
				route.Clients = append(route.Clients, address)
				port.Groups = append(append([]string(nil), port.Groups...), appsName)
			}
		}
	}
	return route, nil
}

// A remote SQL client gets a route only to the published managed primary.
func applyProjectPostgreSQLPeers(authority string, peers []vpc.ServicePeer, networks []store.ProjectNetwork,
	snapshots []vpc.PolicySnapshot) ([]vpc.ServicePeerForward, error) {
	var enabled []vpc.ServicePeer
	for _, peer := range peers {
		if peer.Source.Authority == authority {
			enabled = append(enabled, peer)
			continue
		}
		destination := peer.Destination
		for _, network := range networks {
			if network.ID != destination.VPC || network.SecurityGroups == nil {
				continue
			}
			policy := network.SecurityGroups
			switchPresent := slices.ContainsFunc(policy.Groups, func(group securitygroup.Group) bool {
				return group.Name == peer.LocalGroup && len(group.Ingress) == 0 && len(group.Egress) == 0
			})
			switchAssigned := slices.ContainsFunc(policy.Members, func(member vpc.GroupMember) bool {
				return slices.Contains(member.Groups, peer.LocalGroup)
			})
			if !switchPresent || switchAssigned {
				continue
			}
			for _, cluster := range network.PostgreSQL {
				if cluster.ManagedOperationID != "" && cluster.Spec.PrimaryVMID == destination.VM &&
					cluster.Spec.DBSubnetID == destination.Subnet && cluster.PrimaryIP == destination.IP &&
					cluster.Spec.WriteIP == peer.PostgreSQLWriteIP {
					// The owner activates the peer with an empty VPC group.
					// The actual TAP belongs to the generated primary group.
					peer.LocalGroup = cluster.ID + "-primary"
					enabled = append(enabled, peer)
					break
				}
			}
		}
	}
	return vpc.ApplyServicePeers(authority, enabled, snapshots, nil)
}
