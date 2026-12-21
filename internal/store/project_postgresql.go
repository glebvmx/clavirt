package store

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/vpc"
)

const OpManagedPostgreSQLBackupRequest domain.OpType = "managed_postgresql_backup_request"

const postgreSQLWALEvent = "project_postgresql_wal"
const postgreSQLReplayEvent = "project_postgresql_replay_verified"

type PostgreSQLWAL struct {
	SystemIdentifier string `json:"system_identifier"`
	Timeline         uint32 `json:"timeline"`
	LSN              string `json:"lsn"`
	ReplayLSN        string `json:"replay_lsn,omitempty"`
}

func PostgreSQLLSN(raw string) (uint64, error) {
	high, low, split := strings.Cut(raw, "/")
	upper, upperErr := strconv.ParseUint(high, 16, 32)
	lower, lowerErr := strconv.ParseUint(low, 16, 32)
	if !split || len(high) > 8 || len(low) > 8 || upperErr != nil || lowerErr != nil || upper|lower == 0 {
		return 0, fmt.Errorf("invalid PostgreSQL LSN")
	}
	return upper<<32 | lower, nil
}

// ProjectPostgreSQLWAL reads or records evidence under the original network
// operation. The target is immutable and replay is recorded before fencing.
func (s *Store) ProjectPostgreSQLWAL(id, systemIdentifier string, target *PostgreSQLWAL, replay bool) (PostgreSQLWAL, bool, error) {
	var saved PostgreSQLWAL
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return saved, false, err
	}
	if s.project == nil || op.OpType != OpProjectNetwork || (op.Status != domain.OpRunning && target != nil) {
		return saved, false, sgError(domain.CodeOCC, "PostgreSQL WAL evidence requires the original dispatched intent")
	}
	var request ProjectNetworkRequest
	if json.Unmarshal([]byte(op.Payload), &request) != nil || request.PostgreSQL == nil ||
		request.PostgreSQL.ID == "" || request.PostgreSQL.Delete || request.PostgreSQL.Spec.SystemIdentifier != systemIdentifier {
		return saved, false, sgError(domain.CodeUnknownState, "PostgreSQL WAL evidence has the wrong operation")
	}
	read := func(event string, result *PostgreSQLWAL) error {
		var count int
		var raw string
		err := s.db.QueryRow(`SELECT count(*),coalesce(min(payload),'') FROM operation_audit WHERE operation_id=? AND event=?`, id, event).Scan(&count, &raw)
		if err != nil || count == 0 {
			return err
		}
		if count != 1 || json.Unmarshal([]byte(raw), result) != nil {
			return sgError(domain.CodeUnknownState, "PostgreSQL WAL evidence is inconsistent")
		}
		_, err = PostgreSQLLSN(result.LSN)
		if err != nil || result.SystemIdentifier != systemIdentifier || result.Timeline == 0 {
			return sgError(domain.CodeUnknownState, "PostgreSQL WAL evidence has the wrong identity")
		}
		return nil
	}
	if err := read(postgreSQLWALEvent, &saved); err != nil {
		return saved, false, err
	}
	var verified PostgreSQLWAL
	if err := read(postgreSQLReplayEvent, &verified); err != nil {
		return saved, false, err
	}
	validReplay := func(evidence PostgreSQLWAL) bool {
		actual, err := PostgreSQLLSN(evidence.ReplayLSN)
		required, targetErr := PostgreSQLLSN(saved.LSN)
		evidence.ReplayLSN = ""
		return err == nil && targetErr == nil && evidence == saved && actual >= required
	}
	if saved.ReplayLSN != "" || (verified.LSN != "" && !validReplay(verified)) {
		return saved, false, sgError(domain.CodeUnknownState, "PostgreSQL replay differs from the original target")
	}
	if target == nil {
		return saved, verified.LSN != "", nil
	}
	if _, err := PostgreSQLLSN(target.LSN); err != nil || target.SystemIdentifier != systemIdentifier || target.Timeline == 0 ||
		(!replay && (target.ReplayLSN != "" || (saved.LSN != "" && saved != *target))) || (replay && !validReplay(*target)) {
		return saved, false, sgError(domain.CodeUnknownState, "PostgreSQL WAL target cannot be replaced")
	}
	event := postgreSQLWALEvent
	if replay {
		event = postgreSQLReplayEvent
	} else if saved.LSN != "" {
		return saved, verified.LSN != "", nil
	}
	if replay && verified.LSN != "" {
		return saved, true, nil
	}
	if err := s.appendLiveAuditLocked(id, event, *target); err != nil {
		return saved, false, err
	}
	if replay {
		return saved, true, nil
	}
	return *target, false, nil
}

type ProjectPostgreSQLSpec struct {
	VPCID            string     `json:"vpc_id"`
	AppsSubnetID     string     `json:"apps_subnet_id"`
	DBSubnetID       string     `json:"db_subnet_id"`
	AppsGroup        string     `json:"apps_group"`
	PrimaryVMID      string     `json:"primary_vm_id"`
	StandbyVMID      string     `json:"standby_vm_id"`
	WriteIP          netip.Addr `json:"write_ip"`
	SystemIdentifier string     `json:"system_identifier"`
	CredentialRef    string     `json:"credential_ref"`
}

// ProjectPostgreSQLDatabase is an additive, protected application database.
type ProjectPostgreSQLDatabase struct {
	Name         string `json:"name"`
	Role         string `json:"role"`
	AppsGroup    string `json:"apps_group"`
	AppsSubnetID string `json:"apps_subnet_id"`
}

type ManagedPostgreSQLUser struct {
	Name     string `json:"name"`
	IntentID string `json:"intent_id,omitempty"`
}

type ManagedPostgreSQLDatabase struct {
	Name         string `json:"name"`
	Owner        string `json:"owner"`
	AppsGroup    string `json:"apps_group"`
	AppsSubnetID string `json:"apps_subnet_id"`
	IntentID     string `json:"intent_id,omitempty"`
}

type ProjectPostgreSQL struct {
	ID                 string                      `json:"id"`
	Name               string                      `json:"name"`
	Version            int                         `json:"version"`
	Spec               ProjectPostgreSQLSpec       `json:"spec"`
	PrimaryIP          netip.Addr                  `json:"primary_ip"`
	StandbyRetired     bool                        `json:"standby_retired,omitempty"`
	StandbyIP          netip.Addr                  `json:"standby_ip"`
	ManagedOperationID string                      `json:"managed_operation_id,omitempty"`
	ManagedProtection  string                      `json:"managed_protection,omitempty"`
	AdditionalDatabase *ProjectPostgreSQLDatabase  `json:"additional_database,omitempty"`
	Users              []ManagedPostgreSQLUser     `json:"users,omitempty"`
	Databases          []ManagedPostgreSQLDatabase `json:"databases,omitempty"`
}

type ManagedPostgreSQLHealth struct {
	PrimaryRole    string                         `json:"primary_role"`
	StandbyRole    string                         `json:"standby_role"`
	ReplayLagBytes *uint64                        `json:"replay_lag_bytes,omitempty"`
	Backup         *ManagedPostgreSQLBackupStatus `json:"backup,omitempty"`
}

type ManagedPostgreSQLBackupStatus struct {
	LastBackupAt int64  `json:"last_backup_at"`
	OperationID  string `json:"operation_id,omitempty"`
	FirstWAL     string `json:"first_wal,omitempty"`
	LastWAL      string `json:"last_wal,omitempty"`
	PITRFrom     int64  `json:"pitr_from,omitempty"`
	PITRThrough  int64  `json:"pitr_through,omitempty"`
}

type ProjectPostgreSQLChange struct {
	ID                 string                     `json:"id,omitempty"`
	Name               string                     `json:"name,omitempty"`
	Spec               ProjectPostgreSQLSpec      `json:"spec,omitempty"`
	ExpectedVersion    int                        `json:"expected_version"`
	Delete             bool                       `json:"delete,omitempty"`
	RetireVMs          []string                   `json:"retire_vms,omitempty"`
	RestoreStandby     string                     `json:"restore_standby,omitempty"`
	ManagedDelete      bool                       `json:"managed_delete,omitempty"`
	Protection         *bool                      `json:"deletion_protection,omitempty"`
	AdditionalDatabase *ProjectPostgreSQLDatabase `json:"additional_database,omitempty"`
	User               *ManagedPostgreSQLUser     `json:"user,omitempty"`
	Database           *ManagedPostgreSQLDatabase `json:"database,omitempty"`
}

func projectPostgreSQLID(token string) string {
	sum := sha256.Sum256([]byte("clavirt-postgresql\x00" + token))
	return fmt.Sprintf("pg-%x", sum[:16])
}

func (s *Store) applyProjectPostgreSQLLocked(parent ProjectNetwork, change ProjectPostgreSQLChange, token, managedOperationID string, networks map[string]ProjectNetwork) (ProjectNetwork, error) {
	if parent.VPCID != "" {
		return parent, sgError(domain.CodeUsage, "PostgreSQL clusters belong to a VPC")
	}
	index := -1
	for i, cluster := range parent.PostgreSQL {
		if cluster.ID == change.ID {
			index = i
			break
		}
	}
	switch {
	case change.ID == "" && (change.Delete || change.ExpectedVersion != 0):
		return parent, sgError(domain.CodeUsage, "PostgreSQL create requires zero version")
	case change.ID != "" && index < 0:
		return parent, sgError(domain.CodeNotFound, "project PostgreSQL cluster not found")
	case index >= 0 && parent.PostgreSQL[index].Version != change.ExpectedVersion:
		return parent, sgError(domain.CodeOCC, "project PostgreSQL cluster version differs")
	}
	after := parent
	after.Version++
	after.PostgreSQL = append([]ProjectPostgreSQL(nil), parent.PostgreSQL...)
	if change.RestoreStandby != "" {
		if index < 0 || len(change.RetireVMs) != 0 || change.ManagedDelete || change.Delete || change.Name != "" ||
			change.Protection != nil || change.User != nil || change.Database != nil ||
			change.AdditionalDatabase != nil || change.Spec != (ProjectPostgreSQLSpec{}) {
			return parent, sgError(domain.CodeUsage, "restore requires the original standby and cluster version")
		}
		cluster := &after.PostgreSQL[index]
		if cluster.ManagedOperationID == "" || !cluster.StandbyRetired || change.RestoreStandby != cluster.Spec.StandbyVMID {
			return parent, sgError(domain.CodeConflict, "standby retirement membership differs")
		}
		vm, err := s.getVMLocked(change.RestoreStandby)
		if err != nil || vm.State != domain.VmStopped || !vm.DataProtected || vm.SubnetID != cluster.Spec.DBSubnetID {
			return parent, sgError(domain.CodeConflict, "restore requires the original stopped DATA-protected member")
		}
		lease, err := s.projectVMSubnetLeaseLocked(vm)
		if err != nil || lease.IPv4 != cluster.StandbyIP.String() {
			return parent, sgError(domain.CodeOwnership, "original standby address differs")
		}
		cluster.StandbyRetired = false
		cluster.Version++
		if err := s.checkPostgreSQLGroupsLocked(after); err != nil {
			return parent, err
		}
		return after, nil
	}
	if len(change.RetireVMs) != 0 {
		if index < 0 || change.ManagedDelete || change.Delete || change.Name != "" ||
			change.Protection != nil || change.User != nil || change.Database != nil ||
			change.AdditionalDatabase != nil || change.Spec != (ProjectPostgreSQLSpec{}) {
			return parent, sgError(domain.CodeUsage, "retirement requires exact managed PostgreSQL members and version")
		}
		cluster := &after.PostgreSQL[index]
		spec := cluster.Spec
		pair := slices.Equal(change.RetireVMs, []string{spec.PrimaryVMID, spec.StandbyVMID})
		if cluster.ManagedOperationID == "" || cluster.StandbyRetired ||
			!pair && !slices.Equal(change.RetireVMs, []string{spec.StandbyVMID}) {
			return parent, sgError(domain.CodeConflict, "retirement membership differs")
		}
		for _, id := range change.RetireVMs {
			vm, err := s.getVMLocked(id)
			if err != nil || vm.State != domain.VmStopped || !vm.DataProtected || vm.SubnetID != spec.DBSubnetID {
				return parent, sgError(domain.CodeConflict, "retirement requires stopped DATA-protected members")
			}
		}
		if parent.SecurityGroups != nil {
			cfg := *parent.SecurityGroups
			cfg.Members = slices.DeleteFunc(slices.Clone(cfg.Members), func(member vpc.GroupMember) bool {
				return slices.Contains(change.RetireVMs, member.VMID)
			})
			after.SecurityGroups = &cfg
		}
		if pair {
			after.PostgreSQL = slices.Delete(after.PostgreSQL, index, index+1)
			if len(after.PostgreSQL) == 0 {
				// The journal omits this field when the last cluster leaves.
				after.PostgreSQL = nil
			}
		} else {
			cluster.StandbyRetired = true
			cluster.Version++
		}
		return after, nil
	}
	if change.User != nil || change.Database != nil {
		if index < 0 || change.Delete || change.ManagedDelete || change.Protection != nil ||
			change.AdditionalDatabase != nil || change.Name != "" || change.Spec != (ProjectPostgreSQLSpec{}) ||
			(change.User != nil && change.Database != nil) {
			return parent, sgError(domain.CodeUsage, "one managed PostgreSQL child and the current cluster version required")
		}
		cluster := &after.PostgreSQL[index]
		if err := s.addManagedPostgreSQLChildLocked(cluster, change, networks); err != nil {
			return parent, err
		}
		cluster.Version++
		if err := s.checkPostgreSQLGroupsLocked(after); err != nil {
			return parent, err
		}
		return after, nil
	}
	if change.AdditionalDatabase != nil {
		if index < 0 || change.Delete || change.ManagedDelete || change.Protection != nil ||
			change.Name != "" || change.Spec != (ProjectPostgreSQLSpec{}) {
			return parent, sgError(domain.CodeUsage, "additional PostgreSQL database requires only the original cluster and version")
		}
		cluster := &after.PostgreSQL[index]
		if err := s.prepareProjectPostgreSQLDatabaseLocked(*cluster, *change.AdditionalDatabase, networks); err != nil {
			return parent, err
		}
		cluster.AdditionalDatabase = change.AdditionalDatabase
		cluster.Version++
		if err := s.checkPostgreSQLGroupsLocked(after); err != nil {
			return parent, err
		}
		return after, nil
	}
	if change.Protection != nil {
		if index < 0 || change.Delete || change.ManagedDelete || after.PostgreSQL[index].ManagedOperationID == "" {
			return parent, sgError(domain.CodePolicyDeny, "deletion protection requires an existing managed cluster")
		}
		cluster := &after.PostgreSQL[index]
		if (len(cluster.Users) > 0 || len(cluster.Databases) > 0 || cluster.AdditionalDatabase != nil) && !*change.Protection {
			return parent, sgError(domain.CodePolicyDeny, "this cluster has a protected application database")
		}
		cluster.Version++
		cluster.ManagedProtection = "disabled"
		if *change.Protection {
			cluster.ManagedProtection = "enabled"
		}
		return after, nil
	}
	if change.Delete {
		cluster := after.PostgreSQL[index]
		if cluster.ManagedOperationID != "" {
			if !change.ManagedDelete || cluster.ManagedProtection != "disabled" {
				return parent, sgError(domain.CodePolicyDeny, "managed PostgreSQL needs a prior deletion protection update")
			}
		} else if change.ManagedDelete {
			return parent, sgError(domain.CodePolicyDeny, "managed deletion requires a managed cluster")
		}
		after.PostgreSQL = append(after.PostgreSQL[:index], after.PostgreSQL[index+1:]...)
		if len(after.PostgreSQL) == 0 {
			after.PostgreSQL = nil
		}
		return after, nil
	}
	spec := change.Spec
	if !projectID.MatchString(change.Name) || len(change.Name) > 63 || spec.VPCID != parent.ID ||
		!projectID.MatchString(spec.CredentialRef) || len(spec.CredentialRef) > 63 || spec.PrimaryVMID == spec.StandbyVMID {
		return parent, sgError(domain.CodeUsage, "invalid PostgreSQL name, members, project or credential reference")
	}
	if identity, err := strconv.ParseUint(spec.SystemIdentifier, 10, 64); err != nil || identity == 0 ||
		strconv.FormatUint(identity, 10) != spec.SystemIdentifier {
		return parent, sgError(domain.CodeUsage, "canonical PostgreSQL system identifier required")
	}
	if index < 0 && len(parent.PostgreSQL) >= 16 {
		return parent, sgError(domain.CodeConflict, "VPC PostgreSQL cluster limit reached")
	}
	if index >= 0 {
		managedOperationID = parent.PostgreSQL[index].ManagedOperationID
		if managedOperationID != "" && change.Name != parent.PostgreSQL[index].Name {
			return parent, sgError(domain.CodeUsage, "managed PostgreSQL name is immutable")
		}
		original := parent.PostgreSQL[index].Spec
		swap := original
		swap.PrimaryVMID, swap.StandbyVMID = swap.StandbyVMID, swap.PrimaryVMID
		if spec != original && (spec != swap || parent.PostgreSQL[index].StandbyRetired) {
			return parent, sgError(domain.CodeUsage, "PostgreSQL update permits a name change or an explicit member role swap")
		}
	}
	apps, appsFound := networks[spec.AppsSubnetID]
	db, dbFound := networks[spec.DBSubnetID]
	if !appsFound || !dbFound || apps.VPCID != parent.ID || db.VPCID != parent.ID || apps.ID == db.ID {
		return parent, sgError(domain.CodeOwnership, "app and DB subnets must be distinct members of the VPC")
	}
	prefix, err := netip.ParsePrefix(parent.CIDR)
	if err != nil || !spec.WriteIP.Is4() || !prefix.Contains(spec.WriteIP) ||
		!prefix.Contains(spec.WriteIP.Next()) || spec.WriteIP == prefix.Addr() {
		return parent, sgError(domain.CodeUsage, "PostgreSQL write address must be within the VPC")
	}
	for _, network := range networks {
		if network.VPCID == parent.ID {
			subnet, err := netip.ParsePrefix(network.CIDR)
			if err != nil || subnet.Contains(spec.WriteIP) {
				return parent, sgError(domain.CodeConflict, "PostgreSQL write address overlaps an assigned subnet")
			}
		}
		for _, cluster := range network.PostgreSQL {
			if cluster.ID != change.ID && (cluster.Spec.WriteIP == spec.WriteIP || network.ID == parent.ID &&
				(cluster.Name == change.Name || cluster.usesVM(spec.PrimaryVMID) || cluster.usesVM(spec.StandbyVMID))) {
				return parent, sgError(domain.CodeConflict, "PostgreSQL name, write address or VM is already assigned")
			}
		}
		for _, balancer := range network.ALBs {
			if balancer.Frontend == spec.WriteIP || balancer.Spec.ProxyVMID == spec.PrimaryVMID || balancer.Spec.ProxyVMID == spec.StandbyVMID ||
				projectALBSelectsVM(balancer.Spec, spec.PrimaryVMID) || projectALBSelectsVM(balancer.Spec, spec.StandbyVMID) {
				return parent, sgError(domain.CodeConflict, "PostgreSQL resources overlap an ALB")
			}
		}
	}
	primary, err := s.projectPostgreSQLMemberLocked(spec.PrimaryVMID, db.ID)
	if err != nil {
		return parent, err
	}
	var standby netip.Addr
	if index >= 0 && parent.PostgreSQL[index].StandbyRetired {
		standby = parent.PostgreSQL[index].StandbyIP
	} else {
		standby, err = s.projectPostgreSQLMemberLocked(spec.StandbyVMID, db.ID)
		if err != nil {
			return parent, err
		}
	}
	id := change.ID
	if id == "" {
		id = projectPostgreSQLID(token)
	}
	cluster := ProjectPostgreSQL{
		ID: id, Name: change.Name, Version: change.ExpectedVersion + 1, Spec: spec,
		PrimaryIP: primary, StandbyIP: standby, ManagedOperationID: managedOperationID,
	}
	if index < 0 {
		after.PostgreSQL = append(after.PostgreSQL, cluster)
	} else {
		cluster.ManagedProtection = parent.PostgreSQL[index].ManagedProtection
		cluster.StandbyRetired = parent.PostgreSQL[index].StandbyRetired
		cluster.AdditionalDatabase = parent.PostgreSQL[index].AdditionalDatabase
		cluster.Users = parent.PostgreSQL[index].Users
		cluster.Databases = parent.PostgreSQL[index].Databases
		after.PostgreSQL[index] = cluster
	}
	if err := s.checkPostgreSQLGroupsLocked(after); err != nil {
		return parent, err
	}
	return after, nil
}

func (s *Store) prepareProjectPostgreSQLDatabaseLocked(cluster ProjectPostgreSQL, database ProjectPostgreSQLDatabase, networks map[string]ProjectNetwork) error {
	if cluster.ManagedOperationID == "" || cluster.ManagedProtection == "disabled" || cluster.AdditionalDatabase != nil || len(cluster.Users) != 0 || len(cluster.Databases) != 0 {
		return sgError(domain.CodePolicyDeny, "an additional database requires a protected managed cluster without an additional database")
	}
	op, err := s.getOperationLocked(cluster.ManagedOperationID)
	if err != nil {
		return err
	}
	var original ProjectManagedPostgreSQLSpec
	if op.OpType != OpProjectManagedPostgreSQL || op.Status != domain.OpSucceeded ||
		json.Unmarshal([]byte(op.Payload), &original) != nil || !original.valid() {
		return sgError(domain.CodeUnknownState, "original managed PostgreSQL database identity is unavailable")
	}
	if !original.DeletionProtection && cluster.ManagedProtection != "enabled" {
		return sgError(domain.CodePolicyDeny, "protected managed PostgreSQL cluster required")
	}
	if !additionalDatabaseName.MatchString(database.Name) || !postgresIdentifier.MatchString(database.Role) ||
		database.Name == original.DatabaseName || database.Role == original.AppRole ||
		database.Name == "postgres" || database.Name == "template0" || database.Name == "template1" ||
		database.Role == "postgres" || database.Role == "clavirt_repl" || strings.HasPrefix(database.Role, "pg_") ||
		!projectID.MatchString(database.AppsGroup) || database.AppsGroup == original.AppsGroup ||
		database.AppsGroup == vpc.PostgreSQLBackupGroup {
		return sgError(domain.CodeUsage, "additional PostgreSQL database requires a distinct database, role and apps group")
	}
	subnet, ok := networks[database.AppsSubnetID]
	if !ok || subnet.VPCID != cluster.Spec.VPCID || subnet.ID == cluster.Spec.AppsSubnetID || subnet.ID == cluster.Spec.DBSubnetID {
		return sgError(domain.CodeOwnership, "additional PostgreSQL app needs its own subnet of the existing VPC")
	}
	return nil
}

func (cluster ProjectPostgreSQL) usesVM(id string) bool {
	return cluster.Spec.PrimaryVMID == id || !cluster.StandbyRetired && cluster.Spec.StandbyVMID == id
}

func (s *Store) projectPostgreSQLMemberLocked(id, subnet string) (netip.Addr, error) {
	vm, err := s.getVMLocked(id)
	if err != nil {
		return netip.Addr{}, err
	}
	if vm.SubnetID != subnet || vm.LibvirtUUID == "" || vm.State != domain.VmActive {
		return netip.Addr{}, sgError(domain.CodeOwnership, "active PostgreSQL VMs must belong to the DB subnet")
	}
	lease, err := s.projectVMSubnetLeaseLocked(vm)
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.ParseAddr(lease.IPv4)
}

func (s *Store) checkPostgreSQLGroupsLocked(network ProjectNetwork) error {
	for _, cluster := range network.PostgreSQL {
		for _, g := range network.EgressResources {
			for _, id := range slices.Concat(g.VMIDs, g.PeerVMIDs) {
				if cluster.usesVM(id) {
					return sgError(domain.CodeConflict, "PostgreSQL ports cannot join general-purpose groups")
				}
			}
		}
		config := network.SecurityGroups
		if config == nil {
			return sgError(domain.CodeConflict, "PostgreSQL needs its designated apps group")
		}
		appSubnets := cluster.AppGroupSubnets()
		for _, group := range config.Groups {
			delete(appSubnets, group.Name)
		}
		if len(appSubnets) != 0 {
			return sgError(domain.CodeConflict, "PostgreSQL apps group is absent")
		}
		appSubnets = cluster.AppGroupSubnets()
		for _, member := range config.Members {
			if slices.Contains(member.Groups, cluster.Spec.AppsGroup) {
				for _, group := range member.Groups {
					if group != cluster.Spec.AppsGroup && appSubnets[group] != "" {
						return sgError(domain.CodeConflict, "PostgreSQL application groups must have separate members")
					}
				}
			}
			if cluster.usesVM(member.VMID) {
				if cluster.ManagedOperationID == "" || cluster.Spec.AppsGroup == vpc.PostgreSQLBackupGroup ||
					len(member.Groups) != 1 || member.Groups[0] != vpc.PostgreSQLBackupGroup ||
					!vpc.PostgreSQLBackupAddress(config.Groups).IsValid() {
					return sgError(domain.CodeConflict, "PostgreSQL ports cannot join general-purpose groups")
				}
				continue
			}
			for _, group := range member.Groups {
				subnet, admitted := appSubnets[group]
				if !admitted {
					continue
				}
				vm, err := s.getVMLocked(member.VMID)
				if err != nil || vm.SubnetID != subnet {
					return sgError(domain.CodeOwnership, "PostgreSQL apps group must stay in its apps subnet")
				}
			}
		}
	}
	return nil
}
