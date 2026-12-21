package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/vpc"
)

const (
	OpProjectNetwork                              domain.OpType = "project_network"
	projectNetworkSchemaVersion                                 = 6
	projectVPCPolicySchemaVersion                               = 7
	projectVPCRecoverySchemaVersion                             = 8
	projectALBSchemaVersion                                     = 9
	projectPostgreSQLSchemaVersion                              = 10
	projectPostgreSQLWALSchemaVersion                           = 11
	projectManagedPostgreSQLSchemaVersion                       = 12
	projectManagedPostgreSQLChildrenSchemaVersion               = 13
	networkPrepared                                             = "project_network_prepared"
	networkDispatched                                           = "project_network_dispatched"
	networkApplied                                              = "project_network_applied"
	networkPlanEvent                                            = "project_network_plan"
)

type ProjectNetwork struct {
	EgressResources []vpc.EgressResource `json:"egress_resources,omitempty"`
	ID              string               `json:"id"`
	Name            string               `json:"name"`
	CIDR            string               `json:"cidr"`
	VPCID           string               `json:"vpc_id,omitempty"` // Set on subnets.
	Version         int                  `json:"version"`
	SecurityGroups  *vpc.GroupConfig     `json:"security_groups,omitempty"`
	ALBs            []ProjectALB         `json:"albs,omitempty"`
	PostgreSQL      []ProjectPostgreSQL  `json:"postgresql,omitempty"`
}

type ProjectNetworkRequest struct {
	Egress                       *EgressChange            `json:"egress,omitempty"`
	ID                           string                   `json:"id,omitempty"`
	Name                         string                   `json:"name,omitempty"`
	CIDR                         string                   `json:"cidr,omitempty"`
	VPCID                        string                   `json:"vpc_id,omitempty"`
	Delete                       bool                     `json:"delete,omitempty"`
	ExpectedVersion              int                      `json:"expected_version"`
	SecurityGroups               *vpc.GroupConfig         `json:"security_groups,omitempty"`
	ALB                          *ProjectALBChange        `json:"alb,omitempty"`
	PostgreSQL                   *ProjectPostgreSQLChange `json:"postgresql,omitempty"`
	ManagedPostgreSQLOperationID string                   `json:"managed_postgresql_operation_id,omitempty"`
}

type ProjectNetworkPlan struct {
	Before              *ProjectNetwork `json:"before,omitempty"`
	After               *ProjectNetwork `json:"after,omitempty"`
	PostgreSQLRetireVMs []string        `json:"postgresql_retire_vms,omitempty"`
	PostgreSQLWAL       bool            `json:"postgresql_wal,omitempty"`
	OperationID         string          `json:"-"`
}

func isProjectSchema(version int) bool {
	return version == projectRetiredDataGCSchemaVersion || version >= projectSchemaVersion && version <= projectGrowDataDiskSchemaVersion
}

func SameProjectNetwork(a, b *ProjectNetwork) bool {
	return reflect.DeepEqual(a, b)
}

func (s *Store) hasProjectNetworkHistoryLocked() (bool, error) {
	var exists, count int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='operations'`).Scan(&exists); err != nil || exists == 0 {
		return false, err
	}
	err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=?`, OpProjectNetwork).Scan(&count)
	return count != 0, err
}

func (s *Store) hasProjectVPCPolicyHistoryLocked() (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT (SELECT count(*) FROM operations WHERE op_type=? AND (json_type(payload,'$.security_groups') IS NOT NULL OR json_type(payload,'$.egress') IS NOT NULL))
+(SELECT count(*) FROM operation_audit WHERE event='project_subnet_power')`, OpProjectNetwork).Scan(&count)
	return count != 0, err
}

func (s *Store) hasProjectALBHistoryLocked() (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=? AND json_type(payload,'$.alb')='object'`, OpProjectNetwork).Scan(&count)
	return count != 0, err
}

func (s *Store) hasProjectPostgreSQLHistoryLocked() (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=? AND json_type(payload,'$.postgresql')='object'`, OpProjectNetwork).Scan(&count)
	return count != 0, err
}

func (s *Store) ProjectNetworks() ([]ProjectNetwork, error) {
	if s.project == nil {
		return nil, sgError(domain.CodePolicyDeny, "project network journal required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return nil, err
	}
	defer s.db.Exec(`ROLLBACK`)
	state, err := s.projectNetworksLocked()
	if err != nil {
		return nil, err
	}
	out := make([]ProjectNetwork, 0, len(state))
	for _, network := range state {
		out = append(out, network)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) CheckProjectNetworkIdle() error {
	if s.project == nil {
		return sgError(domain.CodePolicyDeny, "project network journal required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var busy int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type IN (?,?) AND status IN ('pending','running','blocked')`, OpProjectNetwork, OpProjectPortRecovery).Scan(&busy); err != nil {
		return err
	}
	if busy != 0 {
		return sgError(domain.CodeConflict, "project network intent must be reconciled first")
	}
	return nil
}

func (s *Store) projectNetworksLocked() (map[string]ProjectNetwork, error) {
	rows, err := s.db.Query(`SELECT a.payload,o.stage FROM operation_audit a JOIN operations o ON o.operation_id=a.operation_id
WHERE o.op_type=? AND o.status='succeeded' AND a.event=? ORDER BY a.id`, OpProjectNetwork, networkPlanEvent)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	state := make(map[string]ProjectNetwork)
	var applied int
	for rows.Next() {
		var raw, stage string
		var plan ProjectNetworkPlan
		if err := rows.Scan(&raw, &stage); err != nil {
			return nil, err
		}
		if stage != networkApplied || json.Unmarshal([]byte(raw), &plan) != nil || (plan.Before == nil && plan.After == nil) {
			return nil, sgError(domain.CodeUnknownState, "invalid committed project network plan")
		}
		if plan.Before != nil {
			current, found := state[plan.Before.ID]
			if !found || !SameProjectNetwork(&current, plan.Before) {
				return nil, sgError(domain.CodeUnknownState, "project network history differs from the prior state")
			}
			delete(state, plan.Before.ID)
		}
		if plan.After != nil {
			if _, duplicate := state[plan.After.ID]; duplicate {
				return nil, sgError(domain.CodeUnknownState, "project network already exists in history")
			}
			state[plan.After.ID] = *plan.After
		}
		applied++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	var commits int
	err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=? AND status='succeeded'`, OpProjectNetwork).Scan(&commits)
	if err == nil && commits != applied {
		err = sgError(domain.CodeUnknownState, "project network history is incomplete")
	}
	return state, err
}

func (s *Store) projectNetworkPlanLocked(id string) (ProjectNetworkPlan, error) {
	var plan ProjectNetworkPlan
	var raw string
	var count int
	err := s.db.QueryRow(`SELECT count(*),coalesce(min(payload),'') FROM operation_audit WHERE operation_id=? AND event=?`, id, networkPlanEvent).Scan(&count, &raw)
	if err != nil {
		return plan, err
	}
	if count != 1 || json.Unmarshal([]byte(raw), &plan) != nil || (plan.Before == nil && plan.After == nil) {
		return plan, sgError(domain.CodeUnknownState, "original project network plan unavailable")
	}
	plan.OperationID = id
	return plan, nil
}

func (s *Store) ReplayProjectNetwork(req ProjectNetworkRequest, token string) (domain.Operation, ProjectNetworkPlan, bool, error) {
	if s.project == nil {
		return domain.Operation{}, ProjectNetworkPlan{}, false, sgError(domain.CodePolicyDeny, "project network journal required")
	}
	if _, err := projectTokenActor(token, s.project.Authority()); err != nil {
		return domain.Operation{}, ProjectNetworkPlan{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replayProjectNetworkLocked(req, token)
}

// PreviewProjectNetwork validates the prospective journal image before native
// preflight. Admission rechecks OCC and reserves the same intent under the
// node lease, with no host effects in between.
func (s *Store) PreviewProjectNetwork(req ProjectNetworkRequest, token string, occupied []netip.Prefix) (ProjectNetworkPlan, error) {
	if s.project == nil {
		return ProjectNetworkPlan{}, sgError(domain.CodePolicyDeny, "project network journal required")
	}
	if _, err := projectTokenActor(token, s.project.Authority()); err != nil {
		return ProjectNetworkPlan{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return ProjectNetworkPlan{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	state, err := s.projectNetworksLocked()
	if err != nil {
		return ProjectNetworkPlan{}, err
	}
	return s.prepareProjectNetworkLocked(req, token, state, occupied)
}

func (s *Store) replayProjectNetworkLocked(req ProjectNetworkRequest, token string) (domain.Operation, ProjectNetworkPlan, bool, error) {
	op, err := s.getOperationByClientTokenLocked(token)
	var notFound *policy.Error
	if errors.As(err, &notFound) && notFound.Code == domain.CodeNotFound {
		return op, ProjectNetworkPlan{}, false, nil
	}
	if err != nil {
		return op, ProjectNetworkPlan{}, false, err
	}
	payload, _ := json.Marshal(req)
	// Old receipts included a fixed false field. Restore only that exact
	// byte sequence for comparison. A historical true intent cannot replay.
	if op.Payload != string(payload) {
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(op.Payload), &fields) == nil && string(fields["egress_nat"]) == "false" {
			stripped := strings.Replace(op.Payload, `,"egress_nat":false`, "", 1)
			if stripped == string(payload) {
				payload = []byte(op.Payload)
			}
		}
	}
	if err := matchExistingOp(op, OpProjectNetwork, "", string(payload)); err != nil {
		return op, ProjectNetworkPlan{}, true, err
	}
	plan, err := s.projectNetworkPlanLocked(op.OperationID)
	return op, plan, true, err
}

// LookupProjectNetworkIntent reads the original operation and its journaled
// plan without claiming the network writer or dispatching a host effect.
func (s *Store) LookupProjectNetworkIntent(token string) (domain.Operation, ProjectNetworkRequest, ProjectNetworkPlan, bool, error) {
	var request ProjectNetworkRequest
	if s.project == nil {
		return domain.Operation{}, request, ProjectNetworkPlan{}, false, sgError(domain.CodePolicyDeny, "project network journal required")
	}
	if _, err := projectTokenActor(token, s.project.Authority()); err != nil {
		return domain.Operation{}, request, ProjectNetworkPlan{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return domain.Operation{}, request, ProjectNetworkPlan{}, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationByClientTokenLocked(token)
	var typed *policy.Error
	if errors.As(err, &typed) && typed.Code == domain.CodeNotFound {
		return domain.Operation{}, request, ProjectNetworkPlan{}, false, nil
	}
	if err != nil {
		return domain.Operation{}, request, ProjectNetworkPlan{}, false, err
	}
	if op.OpType != OpProjectNetwork || json.Unmarshal([]byte(op.Payload), &request) != nil {
		return domain.Operation{}, request, ProjectNetworkPlan{}, false, sgError(domain.CodeConflict, "token does not identify a project network intent")
	}
	op, plan, found, err := s.replayProjectNetworkLocked(request, token)
	if err != nil || !found {
		return domain.Operation{}, ProjectNetworkRequest{}, ProjectNetworkPlan{}, false, fmt.Errorf("project network intent journal unavailable")
	}
	return op, request, plan, found, err
}

// PrepareProjectNetwork reserves the node's network writer in the existing
// project journal. occupied comes from server-side node inventory under the
// node writer lock; it is never accepted from a tenant.
func (s *Store) PrepareProjectNetwork(req ProjectNetworkRequest, token string, occupied []netip.Prefix) (domain.Operation, ProjectNetworkPlan, bool, error) {
	return s.prepareNetworkWith(req, token, occupied, s.prepareProjectNetworkLocked)
}

func (s *Store) prepareNetworkWith(req ProjectNetworkRequest, token string, occupied []netip.Prefix,
	build func(ProjectNetworkRequest, string, map[string]ProjectNetwork, []netip.Prefix) (ProjectNetworkPlan, error),
) (domain.Operation, ProjectNetworkPlan, bool, error) {
	var op domain.Operation
	var plan ProjectNetworkPlan
	if s.project == nil {
		return op, plan, false, sgError(domain.CodePolicyDeny, "project network journal required")
	}
	actor, err := projectTokenActor(token, s.project.Authority())
	if err != nil {
		return op, plan, false, err
	}
	payload, _ := json.Marshal(req)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, plan, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	if prior, priorPlan, found, err := s.replayProjectNetworkLocked(req, token); found || err != nil {
		return prior, priorPlan, found, err
	}
	var busy int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type IN (?,?) AND status IN ('pending','running','blocked')`, OpProjectNetwork, OpProjectPortRecovery).Scan(&busy); err != nil {
		return op, plan, false, err
	}
	if busy != 0 {
		return op, plan, false, sgError(domain.CodeConflict, "project network intent must be reconciled first")
	}
	state, err := s.projectNetworksLocked()
	if err != nil {
		return op, plan, false, err
	}
	plan, err = build(req, token, state, occupied)
	if err != nil {
		return op, plan, false, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: OpProjectNetwork,
		Status: domain.OpPending, Stage: networkPrepared, CreatedAt: now, UpdatedAt: now, ClientToken: token, Payload: string(payload)}
	plan.OperationID = op.OperationID
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,status,stage,created_at,updated_at,payload,client_token)
VALUES(?,?,?,?,?,?,?,?)`, op.OperationID, op.OpType, op.Status, op.Stage, now, now, op.Payload, token); err != nil {
		return op, plan, false, err
	}
	version := projectNetworkSchemaVersion
	if req.SecurityGroups != nil || req.Egress != nil {
		version = projectVPCPolicySchemaVersion
	}
	if req.ALB != nil {
		version = projectALBSchemaVersion
	}
	if req.PostgreSQL != nil {
		version = projectPostgreSQLWALSchemaVersion
		if req.PostgreSQL.User != nil || req.PostgreSQL.Database != nil {
			version = projectManagedPostgreSQLChildrenSchemaVersion
		}
	}
	if err = s.advanceProjectSchemaLocked(version, true); err != nil {
		return op, plan, false, err
	}
	if err = s.appendLiveAuditLocked(op.OperationID, networkPlanEvent, plan); err != nil {
		return op, plan, false, err
	}
	evidence := map[string]string{"project_id": s.project.ID, "authority_sha256": s.project.Authority(), "actor": actor}
	if err = s.appendLiveAuditLocked(op.OperationID, "project_admission", evidence); err != nil {
		return op, plan, false, err
	}
	return op, plan, false, s.sgCommitLocked()
}

func (s *Store) prepareProjectNetworkLocked(req ProjectNetworkRequest, token string, state map[string]ProjectNetwork, occupied []netip.Prefix) (ProjectNetworkPlan, error) {
	var plan ProjectNetworkPlan
	if err := s.checkManagedPostgreSQLNetworkLocked(req, token, state); err != nil {
		return plan, err
	}
	if req.Egress != nil {
		return s.prepareEgressLocked(req, token, state)
	}
	if req.PostgreSQL != nil {
		current, found := state[req.ID]
		if !found {
			return plan, sgError(domain.CodeNotFound, "PostgreSQL parent VPC not found")
		}
		managed := req.ManagedPostgreSQLOperationID != ""
		if req.Delete || req.Name != "" || req.CIDR != "" || req.VPCID != "" || req.ALB != nil || (!managed && req.SecurityGroups != nil) {
			return plan, sgError(domain.CodeUsage, "PostgreSQL mutation must be separate from other VPC changes")
		}
		base := current
		if managed {
			if err := s.verifyManagedPostgreSQLPublicationLocked(req, current); err != nil {
				return plan, err
			}
			base.SecurityGroups = req.SecurityGroups
		}
		after, err := s.applyProjectPostgreSQLLocked(base, *req.PostgreSQL, token, req.ManagedPostgreSQLOperationID, state)
		if err != nil {
			return plan, err
		}
		return ProjectNetworkPlan{Before: &current, After: &after, PostgreSQLWAL: true, PostgreSQLRetireVMs: req.PostgreSQL.RetireVMs}, nil
	}
	if req.ALB != nil {
		current, found := state[req.ID]
		if !found {
			return plan, sgError(domain.CodeNotFound, "ALB parent VPC not found")
		}
		if req.Delete || req.Name != "" || req.CIDR != "" || req.VPCID != "" || req.SecurityGroups != nil {
			return plan, sgError(domain.CodeUsage, "ALB mutation must be separate from other VPC changes")
		}
		after, err := s.applyProjectALBChangeLocked(current, *req.ALB, token, state)
		if err != nil {
			return plan, err
		}
		return ProjectNetworkPlan{Before: &current, After: &after}, nil
	}
	if req.ID == "" {
		if req.Delete || req.ExpectedVersion != 0 {
			return plan, sgError(domain.CodeUsage, "create requires version zero and no ID")
		}
	} else {
		current, found := state[req.ID]
		if !found {
			return plan, sgError(domain.CodeNotFound, "project network not found")
		}
		if req.ExpectedVersion != current.Version {
			return plan, sgError(domain.CodeOCC, "project network version differs")
		}
		plan.Before = &current
	}
	if req.Delete {
		if req.Name != "" || req.CIDR != "" || req.VPCID != "" || req.SecurityGroups != nil {
			return plan, sgError(domain.CodeUsage, "delete only accepts ID and version")
		}
		if len(plan.Before.EgressResources) > 0 {
			return plan, sgError(domain.CodeConflict, "remove egress resources first")
		}
		for _, r := range state[plan.Before.VPCID].EgressResources {
			for _, subnet := range r.SubnetIDs {
				if subnet == req.ID {
					return plan, sgError(domain.CodeConflict, "subnet attached to NAT gateway")
				}
			}
		}
		if len(plan.Before.ALBs) != 0 {
			return plan, sgError(domain.CodeConflict, "VPC still has load balancers")
		}
		if len(plan.Before.PostgreSQL) != 0 {
			return plan, sgError(domain.CodeConflict, "VPC still has PostgreSQL clusters")
		}
		for _, cluster := range state[plan.Before.VPCID].PostgreSQL {
			if cluster.Spec.DBSubnetID == req.ID {
				return plan, sgError(domain.CodeConflict, "subnet is still used by PostgreSQL")
			}
			for _, subnet := range cluster.AppGroupSubnets() {
				if subnet == req.ID {
					return plan, sgError(domain.CodeConflict, "subnet is still used by PostgreSQL")
				}
			}
		}
		for _, resource := range state {
			if resource.VPCID == req.ID {
				return plan, sgError(domain.CodeConflict, "VPC still has subnets")
			}
		}
		var used bool
		err := s.db.QueryRow(`SELECT EXISTS (
 SELECT 1 FROM vms
 WHERE json_extract(payload,'$.subnet_id')=?1 AND (state<>'destroyed' OR fencing_op_id IS NOT NULL)
 UNION ALL
 SELECT 1 FROM operations AS creation
 WHERE creation.op_type='create' AND json_extract(creation.payload,'$.subnet_id')=?1
 AND NOT(creation.status='failed' AND creation.stage='project_create_rejected_before_host' AND creation.vm_id IS NULL)
 AND NOT EXISTS (
   SELECT 1 FROM vms AS vm
   WHERE creation.status='succeeded' AND creation.stage='done'
   AND vm.vm_id=creation.vm_id AND vm.state='destroyed' AND vm.fencing_op_id IS NULL
   AND json_extract(vm.payload,'$.subnet_id')=?1 AND json_extract(vm.payload,'$.libvirt_uuid')<>''
   AND json_extract(vm.payload,'$.retain_data_retirement')=1
   AND (SELECT count(*)=1 AND min(gc.stage)='done'
          AND min(gc.expected_vm_version)>0 AND min(gc.expected_vm_version)<vm.version
          AND min(gc.expected_vm_version + 1 + (
              SELECT count(DISTINCT data.expected_vm_version) FROM operations AS data
              WHERE data.vm_id=vm.vm_id AND data.op_type='collect_retired_data'
              AND data.status='succeeded' AND data.stage='done'
              AND data.expected_vm_version>gc.expected_vm_version AND data.expected_vm_version<vm.version
          ))=vm.version
        FROM operations AS gc WHERE gc.vm_id=vm.vm_id AND gc.op_type='gc' AND gc.status='succeeded')
   AND NOT EXISTS (SELECT 1 FROM operations AS unfinished WHERE unfinished.vm_id=vm.vm_id
                   AND unfinished.status IN ('pending','running','blocked'))
 )
)`, req.ID).Scan(&used)
		if err != nil {
			return plan, err
		}
		if used {
			return plan, sgError(domain.CodeConflict, "subnet still has retained VM intents")
		}
		return plan, nil
	}
	if !projectID.MatchString(req.Name) || len(req.Name) > 63 || (req.VPCID != "" && req.SecurityGroups != nil) {
		return plan, sgError(domain.CodeUsage, "network name or subnet fields are invalid")
	}
	id := req.ID
	if plan.Before != nil {
		if plan.Before.CIDR != req.CIDR || plan.Before.VPCID != req.VPCID {
			return plan, sgError(domain.CodeUsage, "CIDR and parent are immutable")
		}
	} else {
		sum := sha256.Sum256([]byte("clavirt-network\x00" + token))
		id = fmt.Sprintf("net-%x", sum[:16])
	}
	ranges := append([]netip.Prefix(nil), occupied...)
	if req.VPCID == "" {
		legacy, err := netip.ParsePrefix(s.project.CIDR)
		if err != nil {
			return plan, sgError(domain.CodeUnknownState, "project LAN range unavailable")
		}
		ranges = append(ranges, legacy)
	} else {
		ranges = nil
	}
	for _, resource := range state {
		if resource.VPCID != req.VPCID || resource.ID == id {
			continue
		}
		if resource.Name == req.Name {
			return plan, sgError(domain.CodeConflict, "network name is already used in this scope")
		}
		prefix, err := netip.ParsePrefix(resource.CIDR)
		if err != nil {
			return plan, sgError(domain.CodeUnknownState, "invalid range in project network history")
		}
		ranges = append(ranges, prefix)
	}
	var err error
	if req.VPCID == "" {
		// The node inventory may report this VPC's own active routes on update.
		// Its immutable CIDR was validated and reserved at create time.
		if plan.Before == nil {
			_, err = vpc.CheckCIDR(req.CIDR, ranges)
		}
	} else {
		parent, found := state[req.VPCID]
		if !found || parent.VPCID != "" {
			return plan, sgError(domain.CodeNotFound, "parent VPC not found")
		}
		prefix, _ := netip.ParsePrefix(parent.CIDR)
		var subnet netip.Prefix
		subnet, err = vpc.CheckSubnet(prefix, req.CIDR, ranges)
		if err == nil {
			for _, cluster := range parent.PostgreSQL {
				if subnet.Contains(cluster.Spec.WriteIP) {
					return plan, sgError(domain.CodeConflict, "subnet overlaps a PostgreSQL write address")
				}
			}
		}
	}
	if err != nil {
		return plan, sgError(domain.CodeUsage, err.Error())
	}
	plan.After = &ProjectNetwork{ID: id, Name: req.Name, CIDR: req.CIDR, VPCID: req.VPCID, Version: req.ExpectedVersion + 1}
	if plan.Before != nil {
		plan.After.EgressResources = plan.Before.EgressResources
		plan.After.SecurityGroups = plan.Before.SecurityGroups
		plan.After.ALBs = plan.Before.ALBs
		plan.After.PostgreSQL = plan.Before.PostgreSQL
	}
	if req.SecurityGroups != nil {
		config, err := vpc.NormalizeGroupConfig(*req.SecurityGroups)
		if err != nil {
			return plan, sgError(domain.CodeUsage, err.Error())
		}
		if err := s.checkVPCGroupMembersLocked(id, config, state); err != nil {
			return plan, err
		}
		plan.After.SecurityGroups = config
	}
	if albProxyAssignedGroups(*plan.After) {
		return plan, sgError(domain.CodeConflict, "ALB proxy cannot join a general-purpose security group")
	}
	if err := s.checkPostgreSQLGroupsLocked(*plan.After); err != nil {
		return plan, err
	}
	return plan, nil
}

// ClaimProjectNetwork records the dispatch boundary before the executor invokes
// the backend. A crashed worker leaves a running intent and never sends twice.
func (s *Store) ClaimProjectNetwork(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updateProjectNetworkLocked(id, domain.OpPending, networkPrepared, domain.OpRunning, networkDispatched)
}

// ResumeProjectNetwork records a fresh observation of the before-state under
// the node writer lock. The executor can then resume the original operation.
func (s *Store) ResumeProjectNetwork(id string, observed *ProjectNetwork) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil {
		return sgError(domain.CodePolicyDeny, "project network journal required")
	}
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	if op.OpType != OpProjectNetwork || op.Status != domain.OpRunning || op.Stage != networkDispatched {
		return sgError(domain.CodeOCC, "project network intent is no longer dispatched")
	}
	plan, err := s.projectNetworkPlanLocked(id)
	if err != nil {
		return err
	}
	if !SameProjectNetwork(observed, plan.Before) {
		return sgError(domain.CodeUnknownState, "project network observation does not match the original preimage")
	}
	return s.appendLiveAuditLocked(id, "project_network_resume", observed)
}

// FinishProjectNetwork commits only the exact observed postimage. A mismatch
// leaves the original intent fenced for reconciliation with fresh evidence.
func (s *Store) FinishProjectNetwork(id string, observed *ProjectNetwork) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	plan, err := s.projectNetworkPlanLocked(id)
	if err != nil {
		return err
	}
	if !SameProjectNetwork(observed, plan.After) {
		return sgError(domain.CodeUnknownState, "project network observation does not match the original plan")
	}
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	if op.OpType == OpProjectNetwork && op.Status == domain.OpSucceeded && op.Stage == networkApplied {
		return nil
	}
	return s.updateProjectNetworkLocked(id, domain.OpRunning, networkDispatched, domain.OpSucceeded, networkApplied)
}

func (s *Store) updateProjectNetworkLocked(id string, before domain.OpStatus, beforeStage string, after domain.OpStatus, afterStage string) error {
	if s.project == nil {
		return sgError(domain.CodePolicyDeny, "project network journal required")
	}
	result, err := s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=?
WHERE operation_id=? AND op_type=? AND status=? AND stage=?`, after, afterStage, float64(time.Now().UnixNano())/1e9, id, OpProjectNetwork, before, beforeStage)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sgError(domain.CodeOCC, "project network intent has already transitioned")
	}
	return nil
}
