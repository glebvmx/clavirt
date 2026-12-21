package store

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/vpc"
)

const (
	OpProjectManagedPostgreSQL        domain.OpType = "project_managed_postgresql"
	OpManagedPostgreSQLCreateRequest  domain.OpType = "managed_postgresql_create_request"
	OpManagedPostgreSQLRestoreRequest domain.OpType = "managed_postgresql_restore_request"
	ManagedPostgreSQLOSDiskGiB                      = 10
	managedPostgreSQLReservationEvent               = "managed_postgresql_reservation"
	managedPostgreSQLReserved                       = "managed_postgresql_reserved"
	managedPostgreSQLProvisioning                   = "managed_postgresql_provisioning"
	managedPostgreSQLProfileEvent                   = "managed_postgresql_member_profile"
	managedPostgreSQLReady                          = "managed_postgresql_ready"
)

// ProjectManagedPostgreSQLSpec is the desired configuration before the
// executor has allocated either VM. It contains references only.
type ProjectManagedPostgreSQLSpec struct {
	Name                string                         `json:"name"`
	EngineVersion       string                         `json:"engine_version"`
	VPCID               string                         `json:"vpc_id"`
	AppsSubnetID        string                         `json:"apps_subnet_id"`
	DBSubnetID          string                         `json:"db_subnet_id"`
	AppsGroup           string                         `json:"apps_group"`
	DatabaseName        string                         `json:"database_name"`
	AppRole             string                         `json:"app_role"`
	Member              ProjectManagedPostgreSQLMember `json:"member"`
	BackupRetentionDays uint16                         `json:"backup_retention_days"`
	DeletionProtection  bool                           `json:"deletion_protection"`
	CARef               string                         `json:"ca_ref,omitempty"`
	CredentialRef       string                         `json:"credential_ref,omitempty"`
}

type ProjectManagedPostgreSQLMember struct {
	CPU         int `json:"vcpu"`
	MemoryMiB   int `json:"memory_mib"`
	DataSizeGiB int `json:"data_size_gib"`
}

type ManagedPostgreSQLReservation struct {
	WriteIP netip.Addr `json:"write_ip"`
}

type ManagedPostgreSQLMemberIntent struct {
	Name        string
	CreateToken string
	StartToken  string
}

var additionalDatabaseName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,62}$`)
var postgresIdentifier = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func (spec ProjectManagedPostgreSQLSpec) valid() bool {
	return projectID.MatchString(spec.Name) && len(spec.Name) <= 63 &&
		projectID.MatchString(spec.VPCID) && projectID.MatchString(spec.AppsSubnetID) && projectID.MatchString(spec.DBSubnetID) &&
		spec.AppsSubnetID != spec.DBSubnetID && spec.AppsGroup != "" && spec.EngineVersion == "17" &&
		postgresIdentifier.MatchString(spec.DatabaseName) && postgresIdentifier.MatchString(spec.AppRole) &&
		spec.DatabaseName != "postgres" && spec.DatabaseName != "template0" && spec.DatabaseName != "template1" &&
		!strings.HasPrefix(spec.AppRole, "pg_") && spec.AppRole != "postgres" && spec.AppRole != "clavirt_repl" &&
		spec.Member.CPU > 0 && spec.Member.MemoryMiB > 0 && spec.Member.DataSizeGiB > 0 && spec.BackupRetentionDays > 0
}

func (spec ProjectManagedPostgreSQLSpec) validateNetwork(networks map[string]ProjectNetwork) (ProjectNetwork, error) {
	parent, found := networks[spec.VPCID]
	apps, appsFound := networks[spec.AppsSubnetID]
	db, dbFound := networks[spec.DBSubnetID]
	if !found || parent.VPCID != "" || !appsFound || !dbFound || apps.VPCID != parent.ID || db.VPCID != parent.ID {
		return ProjectNetwork{}, sgError(domain.CodeOwnership, "managed PostgreSQL subnets must belong to its VPC")
	}
	if parent.SecurityGroups == nil || !slices.ContainsFunc(parent.SecurityGroups.Groups, func(group securitygroup.Group) bool {
		return group.Name == spec.AppsGroup
	}) {
		return ProjectNetwork{}, sgError(domain.CodeConflict, "managed PostgreSQL requires a defined apps group")
	}
	return parent, nil
}

// ValidateManagedPostgreSQLRequest checks a proposed scope without reserving a
// network address, provisioning a member or creating Terraform state.
func (s *Store) ValidateManagedPostgreSQLRequest(spec ProjectManagedPostgreSQLSpec) error {
	if s.project == nil || !spec.valid() {
		return sgError(domain.CodeUsage, "invalid managed PostgreSQL specification")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	networks, err := s.projectNetworksLocked()
	if err != nil {
		return err
	}
	_, err = spec.validateNetwork(networks)
	return err
}

func (s *Store) LookupManagedPostgreSQL(spec ProjectManagedPostgreSQLSpec, token string) (domain.Operation, error) {
	var op domain.Operation
	if s.project == nil {
		return op, sgError(domain.CodePolicyDeny, "managed PostgreSQL needs the project journal")
	}
	if _, err := projectTokenActor(token, s.project.Authority()); err != nil {
		return op, err
	}
	if !spec.valid() {
		return op, sgError(domain.CodeUsage, "invalid managed PostgreSQL specification")
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return op, err
	}
	op, err = s.GetOperationByClientToken(token)
	if err != nil {
		return op, err
	}
	return op, matchExistingOp(op, OpProjectManagedPostgreSQL, "", string(payload))
}

// PrepareManagedPostgreSQL binds the immutable request to its endpoint before
// either member is provisioned. A replay reads the same durable reservation.
func (s *Store) PrepareManagedPostgreSQL(spec ProjectManagedPostgreSQLSpec, token string) (domain.Operation, ManagedPostgreSQLReservation, error) {
	var op domain.Operation
	var reservation ManagedPostgreSQLReservation
	if s.project == nil {
		return op, reservation, sgError(domain.CodePolicyDeny, "managed PostgreSQL needs the project journal")
	}
	actor, err := projectTokenActor(token, s.project.Authority())
	if err != nil {
		return op, reservation, err
	}
	if !spec.valid() {
		return op, reservation, sgError(domain.CodeUsage, "invalid managed PostgreSQL specification")
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return op, reservation, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, reservation, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err = s.getOperationByClientTokenLocked(token)
	if err == nil {
		if err = matchExistingOp(op, OpProjectManagedPostgreSQL, "", string(payload)); err != nil {
			return op, reservation, err
		}
		reservation, err = s.managedPostgreSQLReservationLocked(op.OperationID)
		return op, reservation, err
	}
	var absent *policy.Error
	if !errors.As(err, &absent) || absent.Code != domain.CodeNotFound {
		return op, reservation, err
	}
	networks, err := s.projectNetworksLocked()
	if err != nil {
		return op, reservation, err
	}
	parent, err := spec.validateNetwork(networks)
	if err != nil {
		return op, reservation, err
	}
	usage, err := s.projectUsageLocked()
	if err != nil {
		return op, reservation, err
	}
	project, member := s.project, spec.Member
	if project.MaxVMs-usage.VMs < 2 || int64(member.CPU) > (project.MaxCPU-usage.CPU)/2 ||
		int64(member.MemoryMiB) > (project.MaxMemory-usage.Memory)/2 ||
		int64(member.DataSizeGiB) > (project.MaxDisk-usage.Disk)/2-ManagedPostgreSQLOSDiskGiB {
		return op, reservation, sgError(domain.CodePolicyDeny, "project quota cannot fit both PostgreSQL members")
	}
	occupied := make(map[netip.Addr]struct{})
	for _, pg := range parent.PostgreSQL {
		if pg.Name == spec.Name {
			return op, reservation, sgError(domain.CodeConflict, "PostgreSQL name already published in this VPC")
		}
		occupied[pg.Spec.WriteIP] = struct{}{}
	}
	for _, alb := range parent.ALBs {
		occupied[alb.Frontend] = struct{}{}
	}
	var active int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE status IN ('pending','running','blocked') AND
 (op_type=? OR (op_type=? AND json_extract(payload,'$.vpc_id')=?))`,
		OpProjectNetwork, OpProjectManagedPostgreSQL, parent.ID).Scan(&active); err != nil {
		return op, reservation, err
	}
	if active != 0 {
		return op, reservation, sgError(domain.CodeConflict, "reconcile the existing VPC or PostgreSQL operation first")
	}
	reservation.WriteIP, err = nextManagedPostgreSQLIP(parent, networks, occupied)
	if err != nil {
		return op, reservation, err
	}
	now := time.Now().UnixNano()
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", now), OpType: OpProjectManagedPostgreSQL,
		Status: domain.OpPending, Stage: managedPostgreSQLReserved, CreatedAt: float64(now) / 1e9,
		UpdatedAt: float64(now) / 1e9, ClientToken: token, Payload: string(payload)}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,status,stage,created_at,updated_at,payload,client_token)
VALUES(?,?,?,?,?,?,?,?)`, op.OperationID, op.OpType, op.Status, op.Stage, op.CreatedAt, op.UpdatedAt, op.Payload, token); err != nil {
		return op, reservation, err
	}
	if err = s.advanceProjectSchemaLocked(projectManagedPostgreSQLSchemaVersion, true); err != nil {
		return op, reservation, err
	}
	if err = s.appendLiveAuditLocked(op.OperationID, managedPostgreSQLReservationEvent, reservation); err != nil {
		return op, reservation, err
	}
	if err = s.appendLiveAuditLocked(op.OperationID, "project_admission", map[string]string{
		"project_id": project.ID, "authority_sha256": project.Authority(), "actor": actor,
	}); err != nil {
		return op, reservation, err
	}
	return op, reservation, s.sgCommitLocked()
}

// StartManagedPostgreSQLProvisioning transitions the original managed intent
// once and derives immutable child identities for the ordinary VM executor.
func (s *Store) StartManagedPostgreSQLProvisioning(id string, profileHash [32]byte) ([2]ManagedPostgreSQLMemberIntent, error) {
	var members [2]ManagedPostgreSQLMemberIntent
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil {
		return members, sgError(domain.CodePolicyDeny, "managed PostgreSQL needs the project journal")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return members, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return members, err
	}
	if op.OpType != OpProjectManagedPostgreSQL {
		return members, sgError(domain.CodeOwnership, "operation does not own managed PostgreSQL members")
	}
	if _, err := s.managedPostgreSQLReservationLocked(id); err != nil {
		return members, err
	}
	if _, err := projectTokenActor(op.ClientToken, s.project.Authority()); err != nil {
		return members, err
	}
	switch {
	case op.Status == domain.OpPending && op.Stage == managedPostgreSQLReserved:
		if err := s.appendLiveAuditLocked(id, managedPostgreSQLProfileEvent, fmt.Sprintf("%x", profileHash)); err != nil {
			return members, err
		}
		if _, err := s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=? WHERE operation_id=?`,
			domain.OpRunning, managedPostgreSQLProvisioning, float64(time.Now().UnixNano())/1e9, id); err != nil {
			return members, err
		}
	case op.Status == domain.OpRunning && op.Stage == managedPostgreSQLProvisioning:
		var count int
		var hash string
		if err := s.db.QueryRow(`SELECT count(*),coalesce(min(json_extract(payload,'$')),'')
FROM operation_audit WHERE operation_id=? AND event=?`, id, managedPostgreSQLProfileEvent).Scan(&count, &hash); err != nil {
			return members, err
		}
		if count != 1 || hash != fmt.Sprintf("%x", profileHash) {
			return members, sgError(domain.CodeOwnership, "managed PostgreSQL member profile differs from original intent")
		}
	default:
		return members, sgError(domain.CodeConflict, "managed PostgreSQL intent is outside provisioning")
	}

	return s.managedPostgreSQLMemberIntents(op), s.sgCommitLocked()
}

func managedPostgreSQLChildToken(op domain.Operation, step string) string {
	prefix := op.ClientToken[:strings.LastIndexByte(op.ClientToken, ':')+1]
	sum := sha256.Sum256([]byte("clavirt-managed-postgresql\x00" + op.ClientToken + "\x00" + step))
	return fmt.Sprintf("%s%x", prefix, sum)
}

func (s *Store) managedPostgreSQLMemberIntents(op domain.Operation) (members [2]ManagedPostgreSQLMemberIntent) {
	for i, role := range [...]string{"a", "b"} {
		identity := sha256.Sum256([]byte("clavirt-managed-postgresql-member\x00" + op.ClientToken + "\x00" + role))
		members[i] = ManagedPostgreSQLMemberIntent{
			Name:        fmt.Sprintf("p-%s--pg-%x-%s", s.project.ID, identity[:10], role),
			CreateToken: managedPostgreSQLChildToken(op, "create-"+role),
			StartToken:  managedPostgreSQLChildToken(op, "start-"+role),
		}
	}
	return members
}

// ManagedPostgreSQLReplicationRequest opens TCP 5432 between the exact two
// started members. At this phase there is still no published client endpoint.
func (s *Store) ManagedPostgreSQLReplicationRequest(id string) (ProjectNetworkRequest, string, error) {
	var request ProjectNetworkRequest
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil {
		return request, "", sgError(domain.CodePolicyDeny, "managed PostgreSQL needs the project journal")
	}
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return request, "", err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return request, "", err
	}
	if op.OpType != OpProjectManagedPostgreSQL || op.Status != domain.OpRunning || op.Stage != managedPostgreSQLProvisioning {
		return request, "", sgError(domain.CodeConflict, "managed PostgreSQL intent is outside provisioning")
	}
	var spec ProjectManagedPostgreSQLSpec
	if json.Unmarshal([]byte(op.Payload), &spec) != nil || !spec.valid() {
		return request, "", sgError(domain.CodeUnknownState, "managed PostgreSQL specification is unreadable")
	}
	if _, err := projectTokenActor(op.ClientToken, s.project.Authority()); err != nil {
		return request, "", err
	}
	token := managedPostgreSQLChildToken(op, "replication")
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		if prior.OpType != OpProjectNetwork || json.Unmarshal([]byte(prior.Payload), &request) != nil ||
			request.ManagedPostgreSQLOperationID != id || request.ID != spec.VPCID || request.SecurityGroups == nil {
			return request, "", sgError(domain.CodeOwnership, "PostgreSQL replication request differs from original intent")
		}
		return request, token, nil
	}
	var absent *policy.Error
	if !errors.As(err, &absent) || absent.Code != domain.CodeNotFound {
		return request, "", err
	}
	networks, err := s.projectNetworksLocked()
	if err != nil {
		return request, "", err
	}
	parent, err := spec.validateNetwork(networks)
	if err != nil {
		return request, "", err
	}
	config := vpc.GroupConfig{
		Groups:  slices.Clone(parent.SecurityGroups.Groups),
		Members: slices.Clone(parent.SecurityGroups.Members),
	}
	name := "pg-repl-" + token[len(token)-16:]
	rules := []securitygroup.Rule{
		{Protocol: "tcp", DestinationPort: 5432, Groups: []string{name}},
		{Protocol: "tcp", SourcePort: 5432, Groups: []string{name}},
	}
	config.Groups = append(config.Groups, securitygroup.Group{Name: name, Ingress: rules, Egress: rules})
	members, err := s.managedPostgreSQLMembersLocked(op, spec.DBSubnetID)
	if err != nil {
		return request, "", err
	}
	for _, vm := range members {
		config.Members = append(config.Members, vpc.GroupMember{VMID: vm.VmID, Groups: []string{name}})
	}
	request = ProjectNetworkRequest{
		ID: parent.ID, Name: parent.Name, CIDR: parent.CIDR,
		ExpectedVersion: parent.Version, SecurityGroups: &config, ManagedPostgreSQLOperationID: id,
	}
	return request, token, nil
}

func (s *Store) managedPostgreSQLMembersLocked(op domain.Operation, subnetID string) ([2]domain.VmRecord, error) {
	var members [2]domain.VmRecord
	for i, intent := range s.managedPostgreSQLMemberIntents(op) {
		started, err := s.getOperationByClientTokenLocked(intent.StartToken)
		if err != nil {
			return members, err
		}
		if started.OpType != domain.OpStart || started.Status != domain.OpSucceeded {
			return members, sgError(domain.CodeUnknownState, "original PostgreSQL member start is unresolved")
		}
		vm, err := s.getVMLocked(started.VmID)
		if err != nil {
			return members, err
		}
		if vm.Name != intent.Name || vm.SubnetID != subnetID || vm.State != domain.VmActive || !vm.DataProtected {
			return members, sgError(domain.CodeOwnership, "PostgreSQL member identity differs from create intent")
		}
		members[i] = vm
	}
	return members, nil
}

type ManagedPostgreSQLDataMember struct {
	VM             domain.VmRecord
	Volume         domain.Volume
	SizeGiB        int
	FilesystemUUID string
}

// ManagedPostgreSQLCredentialsDir derives storage for generated server keys
// from the original operation and the existing project private directory.
func (s *Store) ManagedPostgreSQLCredentialsDir(id string) (string, error) {
	if s.project == nil {
		return "", sgError(domain.CodePolicyDeny, "managed PostgreSQL needs the project journal")
	}
	op, err := s.GetOperation(id)
	if err != nil {
		return "", err
	}
	if op.OpType != OpProjectManagedPostgreSQL || op.Status != domain.OpRunning || op.Stage != managedPostgreSQLProvisioning ||
		!projectID.MatchString(op.OperationID) {
		return "", sgError(domain.CodeOwnership, "original managed PostgreSQL provisioning operation required")
	}
	return filepath.Join(s.project.StorageRoot, "private", "postgresql-"+op.OperationID), nil
}

// ManagedPostgreSQLDataMembers provides the exact devices created by the
// original VM intents. Only these disks are eligible for guest initialization.
func (s *Store) ManagedPostgreSQLDataMembers(id string) ([2]ManagedPostgreSQLDataMember, error) {
	return s.managedPostgreSQLDataMembers(id, false)
}

func (s *Store) PublishedManagedPostgreSQLDataMembers(id string) ([2]ManagedPostgreSQLDataMember, error) {
	return s.managedPostgreSQLDataMembers(id, true)
}

func (s *Store) managedPostgreSQLDataMembers(id string, published bool) ([2]ManagedPostgreSQLDataMember, error) {
	var result [2]ManagedPostgreSQLDataMember
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil {
		return result, sgError(domain.CodePolicyDeny, "managed PostgreSQL needs the project journal")
	}
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return result, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return result, err
	}
	if op.OpType != OpProjectManagedPostgreSQL ||
		published && (op.Status != domain.OpSucceeded || op.Stage != managedPostgreSQLReady) ||
		!published && (op.Status != domain.OpRunning || op.Stage != managedPostgreSQLProvisioning) {
		return result, sgError(domain.CodeConflict, "managed PostgreSQL intent is outside the requested DATA phase")
	}
	if _, err := projectTokenActor(op.ClientToken, s.project.Authority()); err != nil {
		return result, err
	}
	var spec ProjectManagedPostgreSQLSpec
	if json.Unmarshal([]byte(op.Payload), &spec) != nil || !spec.valid() {
		return result, sgError(domain.CodeUnknownState, "managed PostgreSQL specification is unreadable")
	}
	members, err := s.managedPostgreSQLMembersLocked(op, spec.DBSubnetID)
	if err != nil {
		return result, err
	}
	for i, vm := range members {
		var volume domain.Volume
		for _, candidate := range vm.Volumes {
			if candidate.Kind != "data" {
				continue
			}
			if volume.VolumeID != "" || candidate.OwnerVmID != vm.VmID || !candidate.DataProtected || candidate.VolumeID == "" || candidate.Path == "" {
				return result, sgError(domain.CodeOwnership, "managed PostgreSQL DATA volume ownership differs")
			}
			volume = candidate
		}
		if volume.VolumeID == "" {
			return result, sgError(domain.CodeOwnership, "managed PostgreSQL member lacks its DATA volume")
		}
		sum := sha256.Sum256([]byte("clavirt-managed-postgresql-data\x00" + op.ClientToken + "\x00" + vm.LibvirtUUID + "\x00" + volume.VolumeID))
		sum[6] = sum[6]&0x0f | 0x50
		sum[8] = sum[8]&0x3f | 0x80
		result[i] = ManagedPostgreSQLDataMember{VM: vm, Volume: volume, SizeGiB: spec.Member.DataSizeGiB,
			FilesystemUUID: fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])}
	}
	return result, nil
}

// Keep the reserved route and its two subnets stable until bootstrap publishes
// or reconciles. Other VPCs can continue changing independently.
func (s *Store) checkManagedPostgreSQLNetworkLocked(req ProjectNetworkRequest, token string, networks map[string]ProjectNetwork) error {
	vpcID := req.VPCID
	if network, exists := networks[req.ID]; exists {
		vpcID = network.ID
		if network.VPCID != "" {
			vpcID = network.VPCID
		}
	}
	if vpcID == "" && req.ManagedPostgreSQLOperationID == "" {
		return nil
	}
	var active int
	var opID string
	if err := s.db.QueryRow(`SELECT count(*),coalesce(min(operation_id),'') FROM operations WHERE op_type=? AND status IN ('pending','running','blocked')
AND json_extract(payload,'$.vpc_id')=?`, OpProjectManagedPostgreSQL, vpcID).Scan(&active, &opID); err != nil {
		return err
	}
	if req.ManagedPostgreSQLOperationID != "" {
		if active != 1 || req.ManagedPostgreSQLOperationID != opID || req.ID != vpcID || req.SecurityGroups == nil {
			return sgError(domain.CodeOwnership, "invalid PostgreSQL replication intent")
		}
		op, err := s.getOperationLocked(opID)
		if err != nil {
			return err
		}
		step := "replication"
		if req.PostgreSQL != nil {
			step = "publish"
		}
		if op.Stage != managedPostgreSQLProvisioning || op.Status != domain.OpRunning || token != managedPostgreSQLChildToken(op, step) {
			return sgError(domain.CodeOwnership, "PostgreSQL network request differs from its original operation")
		}
		return nil
	}
	if active != 0 {
		return sgError(domain.CodeConflict, "VPC has an unresolved managed PostgreSQL operation")
	}
	return nil
}

func (s *Store) managedPostgreSQLReservationLocked(operationID string) (ManagedPostgreSQLReservation, error) {
	var reservation ManagedPostgreSQLReservation
	var count int
	var raw string
	if err := s.db.QueryRow(`SELECT count(*),coalesce(min(payload),'') FROM operation_audit WHERE operation_id=? AND event=?`,
		operationID, managedPostgreSQLReservationEvent).Scan(&count, &raw); err != nil {
		return reservation, err
	}
	if count != 1 || json.Unmarshal([]byte(raw), &reservation) != nil || !reservation.WriteIP.Is4() || !reservation.WriteIP.IsPrivate() {
		return reservation, sgError(domain.CodeUnknownState, "original PostgreSQL endpoint reservation unavailable")
	}
	return reservation, nil
}

// nextManagedPostgreSQLIP scans only gaps between subnet ranges and existing
// services. The caller must persist the answer in the admission transaction.
func nextManagedPostgreSQLIP(parent ProjectNetwork, networks map[string]ProjectNetwork, occupied map[netip.Addr]struct{}) (netip.Addr, error) {
	prefix, err := vpc.CheckCIDR(parent.CIDR, nil)
	if err != nil {
		return netip.Addr{}, sgError(domain.CodeUnknownState, "invalid managed PostgreSQL VPC range")
	}
	var subnets []netip.Prefix
	for _, network := range networks {
		if network.VPCID != parent.ID {
			continue
		}
		subnet, err := vpc.CheckSubnet(prefix, network.CIDR, nil)
		if err != nil {
			return netip.Addr{}, sgError(domain.CodeUnknownState, "invalid subnet in managed PostgreSQL VPC")
		}
		subnets = append(subnets, subnet)
	}
	for address := prefix.Addr().Next(); prefix.Contains(address.Next()); {
		start := address
		for _, subnet := range subnets {
			if subnet.Contains(address) {
				last := subnet.Addr().As4()
				binary.BigEndian.PutUint32(last[:], binary.BigEndian.Uint32(last[:])|(^uint32(0)>>subnet.Bits()))
				address = netip.AddrFrom4(last).Next()
				break
			}
		}
		if address != start {
			continue
		}
		if _, reserved := occupied[address]; !reserved {
			return address, nil
		}
		address = address.Next()
	}
	return netip.Addr{}, sgError(domain.CodeConflict, "VPC has no free managed PostgreSQL endpoint")
}
