package store

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/vpc"
)

func (cluster ProjectPostgreSQL) AppGroupSubnets() map[string]string {
	groups := map[string]string{cluster.Spec.AppsGroup: cluster.Spec.AppsSubnetID}
	if legacy := cluster.AdditionalDatabase; legacy != nil {
		groups[legacy.AppsGroup] = legacy.AppsSubnetID
	}
	for _, database := range cluster.Databases {
		groups[database.AppsGroup] = database.AppsSubnetID
	}
	return groups
}

func (s *Store) addManagedPostgreSQLChildLocked(cluster *ProjectPostgreSQL, change ProjectPostgreSQLChange, networks map[string]ProjectNetwork) error {
	if cluster.ManagedOperationID == "" || cluster.ManagedProtection == "disabled" {
		return sgError(domain.CodePolicyDeny, "a protected managed PostgreSQL cluster is required")
	}
	op, err := s.getOperationLocked(cluster.ManagedOperationID)
	var original ProjectManagedPostgreSQLSpec
	if err != nil || op.OpType != OpProjectManagedPostgreSQL || op.Status != domain.OpSucceeded ||
		json.Unmarshal([]byte(op.Payload), &original) != nil || !original.valid() {
		return sgError(domain.CodeUnknownState, "original managed PostgreSQL database identity is unavailable")
	}
	if !original.DeletionProtection && cluster.ManagedProtection != "enabled" {
		return sgError(domain.CodePolicyDeny, "a protected managed PostgreSQL cluster is required")
	}
	if user := change.User; user != nil {
		if !postgresIdentifier.MatchString(user.Name) || user.Name == "postgres" || user.Name == "clavirt_repl" ||
			strings.HasPrefix(user.Name, "pg_") || !projectID.MatchString(user.IntentID) {
			return sgError(domain.CodeUsage, "a dedicated PostgreSQL user and intent are required")
		}
		if user.Name == original.AppRole || (cluster.AdditionalDatabase != nil && user.Name == cluster.AdditionalDatabase.Role) ||
			slices.ContainsFunc(cluster.Users, func(old ManagedPostgreSQLUser) bool { return old.Name == user.Name }) {
			return sgError(domain.CodeConflict, "PostgreSQL user already exists")
		}
		cluster.Users = append(slices.Clone(cluster.Users), *user)
		return nil
	}

	database := change.Database
	if !additionalDatabaseName.MatchString(database.Name) || database.Name == "postgres" ||
		database.Name == "template0" || database.Name == "template1" ||
		!projectID.MatchString(database.IntentID) || !projectID.MatchString(database.AppsGroup) ||
		database.AppsGroup == vpc.PostgreSQLBackupGroup {
		return sgError(domain.CodeUsage, "a dedicated PostgreSQL database, app group and intent are required")
	}
	if database.Name == original.DatabaseName || (cluster.AdditionalDatabase != nil && database.Name == cluster.AdditionalDatabase.Name) ||
		slices.ContainsFunc(cluster.Databases, func(old ManagedPostgreSQLDatabase) bool { return old.Name == database.Name }) {
		return sgError(domain.CodeConflict, "PostgreSQL database already exists")
	}
	if !slices.ContainsFunc(cluster.Users, func(user ManagedPostgreSQLUser) bool { return user.Name == database.Owner }) {
		return sgError(domain.CodeNotFound, "database owner must be a managed PostgreSQL user")
	}
	subnet, ok := networks[database.AppsSubnetID]
	if !ok || subnet.VPCID != cluster.Spec.VPCID || subnet.ID == cluster.Spec.DBSubnetID {
		return sgError(domain.CodeOwnership, "PostgreSQL applications must use an apps subnet in the existing VPC")
	}
	if existing := cluster.AppGroupSubnets()[database.AppsGroup]; existing != "" && existing != subnet.ID {
		return sgError(domain.CodeConflict, "PostgreSQL apps group already belongs to another subnet")
	}
	cluster.Databases = append(slices.Clone(cluster.Databases), *database)
	return nil
}
