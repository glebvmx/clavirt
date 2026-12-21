//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/store"
)

var additionalDatabasePassword = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

func isAdditionalDatabaseChange(before, after *store.ProjectPostgreSQL) bool {
	return before != nil && after != nil && (before.AdditionalDatabase == nil && after.AdditionalDatabase != nil ||
		len(after.Users) == len(before.Users)+1 || len(after.Databases) == len(before.Databases)+1)
}

func (n *ProjectNetworkRuntime) readAdditionalDatabasePassword(database *store.ProjectPostgreSQLDatabase) (string, error) {
	path := filepath.Join(n.profile.StorageRoot, "private", "postgresql-databases", database.Role+".password")
	raw, err := fssecure.ReadOwnerOnlyFile(path)
	password := strings.TrimSpace(string(raw))
	if err != nil || !additionalDatabasePassword.MatchString(password) {
		return "", fmt.Errorf("additional PostgreSQL protected credential unavailable")
	}
	return password, nil
}

func (n *ProjectNetworkRuntime) changeAdditionalDatabase(ctx context.Context, before, cluster *store.ProjectPostgreSQL, operationID string, apply bool) (bool, error) {
	database := cluster.AdditionalDatabase
	var user *store.ManagedPostgreSQLUser
	managedDatabase := len(cluster.Databases) > len(before.Databases)
	if managedDatabase {
		child := cluster.Databases[len(cluster.Databases)-1]
		database = &store.ProjectPostgreSQLDatabase{Name: child.Name, Role: child.Owner, AppsGroup: child.AppsGroup, AppsSubnetID: child.AppsSubnetID}
	} else if len(cluster.Users) > len(before.Users) {
		user = &cluster.Users[len(cluster.Users)-1]
	}
	if err := n.observePostgreSQLPair(ctx, cluster, true); err != nil {
		return false, err
	}
	origin, err := n.journal.GetOperation(cluster.ManagedOperationID)
	var spec store.ProjectManagedPostgreSQLSpec
	if err != nil || json.Unmarshal([]byte(origin.Payload), &spec) != nil ||
		spec.VPCID != cluster.Spec.VPCID || spec.AppsSubnetID != cluster.Spec.AppsSubnetID ||
		spec.CredentialRef != cluster.Spec.CredentialRef {
		return false, fmt.Errorf("original managed PostgreSQL metadata unavailable")
	}
	data, err := n.journal.PublishedManagedPostgreSQLDataMembers(cluster.ManagedOperationID)
	if err != nil {
		return false, err
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return false, err
	}
	apps := projectSubnetByID(networks, spec.AppsSubnetID)
	if apps.VPCID != spec.VPCID || apps.CIDR == "" {
		return false, fmt.Errorf("original managed PostgreSQL apps subnet unavailable")
	}
	appCIDR := func(id string) (string, error) {
		subnet := projectSubnetByID(networks, id)
		if subnet.VPCID != spec.VPCID || subnet.CIDR == "" || id == spec.DBSubnetID {
			return "", fmt.Errorf("managed PostgreSQL child apps subnet unavailable")
		}
		return subnet.CIDR, nil
	}
	var additionalCIDR string
	if user == nil {
		additionalCIDR, err = appCIDR(database.AppsSubnetID)
		if err != nil {
			return false, err
		}
	}
	type hbaRule struct {
		Database string `json:"database"`
		Owner    string `json:"owner"`
		CIDR     string `json:"cidr"`
	}
	prior := make([]hbaRule, 0, len(before.Databases)+1)
	if managedDatabase {
		if legacy := before.AdditionalDatabase; legacy != nil {
			cidr, err := appCIDR(legacy.AppsSubnetID)
			if err != nil {
				return false, err
			}
			prior = append(prior, hbaRule{legacy.Name, legacy.Role, cidr})
		}
		for _, existing := range before.Databases {
			cidr, err := appCIDR(existing.AppsSubnetID)
			if err != nil {
				return false, err
			}
			prior = append(prior, hbaRule{existing.Name, existing.Owner, cidr})
		}
	}
	if data[0].VM.VmID == cluster.Spec.PrimaryVMID {
		data[0], data[1] = data[1], data[0]
	}
	if data[0].VM.VmID != cluster.Spec.StandbyVMID || data[1].VM.VmID != cluster.Spec.PrimaryVMID ||
		data[0].VM.IP != cluster.StandbyIP.String() || data[1].VM.IP != cluster.PrimaryIP.String() {
		return false, fmt.Errorf("original managed PostgreSQL members differ")
	}
	password := ""
	if (apply || operationID == "") && !managedDatabase {
		credential := database
		if user != nil {
			credential = &store.ProjectPostgreSQLDatabase{Role: user.Name}
		}
		password, err = n.readAdditionalDatabasePassword(credential)
		if err != nil {
			return false, err
		}
	}
	mode := "observe-additional-database"
	if apply {
		mode = "apply-additional-database"
	}
	ready := true
	// Stage the standby HBA before a role or database can replicate to it.
	for i, member := range data {
		if err := n.checkManagedPostgreSQLGuest(ctx, member); err != nil {
			return false, err
		}
		role, peer := "standby", cluster.PrimaryIP
		if i == 1 {
			role, peer = "primary", cluster.StandbyIP
		}
		var request map[string]string
		if user != nil {
			request = map[string]string{"mode": strings.Replace(mode, "additional-database", "postgresql-user", 1),
				"role": role, "operation_id": operationID, "filesystem_uuid": member.FilesystemUUID,
				"system_identifier": cluster.Spec.SystemIdentifier, "credential_ref": cluster.Spec.CredentialRef,
				"app_role": user.Name}
		} else {
			request = additionalDatabaseGuestRequest(mode, role, operationID, member.FilesystemUUID, apps.CIDR, additionalCIDR, peer, cluster.Spec, spec, database)
			if managedDatabase {
				rules, err := json.Marshal(prior)
				if err != nil {
					return false, err
				}
				request["prior_databases"] = string(rules)
			}
		}
		if apply && i == 1 && !managedDatabase {
			request["password"] = password
		}
		payload, err := json.Marshal(request)
		if err != nil {
			return false, err
		}
		result, err := n.runProjectPostgreSQLProgram(ctx, member.VM.LibvirtUUID, managedPostgreSQLGuestProgram, payload)
		var proof struct {
			Role  string `json:"role"`
			Ready *bool  `json:"ready"`
		}
		if err != nil || json.Unmarshal(result, &proof) != nil || proof.Role != role || proof.Ready == nil {
			return false, fmt.Errorf("managed PostgreSQL %s database state unavailable", role)
		}
		ready = ready && *proof.Ready
	}
	return ready, nil
}

func additionalDatabaseGuestRequest(mode, role, operationID, filesystem, apps, additionalApps string, peer netip.Addr, publication store.ProjectPostgreSQLSpec, original store.ProjectManagedPostgreSQLSpec, database *store.ProjectPostgreSQLDatabase) map[string]string {
	return map[string]string{
		"mode": mode, "role": role, "operation_id": operationID, "filesystem_uuid": filesystem,
		"system_identifier": publication.SystemIdentifier, "credential_ref": publication.CredentialRef,
		"peer_ip": peer.String(), "apps_cidr": apps, "additional_apps_cidr": additionalApps, "original_db": original.DatabaseName, "original_role": original.AppRole,
		"database": database.Name, "app_role": database.Role,
	}
}
