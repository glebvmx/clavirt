package store

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

const OpProjectPortRecovery domain.OpType = "project_port_recovery"

const projectPortRecoverySchemaVersion = 19
const projectPortRecoveryBaseKey = "project_port_recovery_base_schema"

const (
	projectPortPrepared = "project_port_prepared"
	projectPortCalling  = "project_port_calling"
	projectPortAck      = "project_port_acknowledged"
)

type ProjectPortRecoveryRequest struct {
	VMID          string `json:"vm_id"`
	UUID          string `json:"vm_uuid"`
	Version       int    `json:"expected_version"`
	SubnetVersion int    `json:"expected_subnet_version"`
	VPCVersion    int    `json:"expected_vpc_version"`
	Action        string `json:"action"`
	Token         string `json:"client_token"`
}

type ProjectPortRecoveryPlan struct {
	Request ProjectPortRecoveryRequest `json:"request"`
	BootID  string                     `json:"boot_id"`
	VM      domain.VmRecord            `json:"vm"`
	Subnet  ProjectNetwork             `json:"subnet"`
	VPC     ProjectNetwork             `json:"vpc"`
	Before  securitygroup.LinkSnapshot `json:"before"`
}

var projectPortBootID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

type ProjectPortColdProof struct {
	BootID         string                            `json:"boot_id"`
	HostUUID       string                            `json:"host_uuid"`
	FirewallAbsent bool                              `json:"firewall_absent"`
	Port           securitygroup.LinkColdObservation `json:"port"`
}

// The temporary schema fence prevents an older owner from changing the network
// while it cannot understand an unfinished recovery operation.
func (s *Store) projectPortRecoveryBaseLocked() (int, error) {
	var otherMarker int
	if err := s.db.QueryRow(`SELECT count(*) FROM schema_meta WHERE key='host_shutdown_base_schema'`).Scan(&otherMarker); err != nil || otherMarker != 0 {
		return 0, sgError(domain.CodeUnknownState, "conflicting host shutdown and project port schema markers")
	}
	var raw string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, projectPortRecoveryBaseKey).Scan(&raw); err != nil {
		return 0, err
	}
	base, err := parseSchemaVersion(raw)
	if err != nil || (base >= projectPortRecoverySchemaVersion && base != projectRetiredDataGCSchemaVersion) {
		return 0, sgError(domain.CodeUnknownState, "invalid project port recovery base schema")
	}
	var active int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=? AND status IN ('pending','running','blocked')`, OpProjectPortRecovery).Scan(&active); err != nil || active != 1 {
		return 0, sgError(domain.CodeUnknownState, "project port recovery schema has no single active intent")
	}
	return base, nil
}

func (s *Store) fenceProjectPortRecoverySchemaLocked() error {
	var otherMarker int
	if err := s.db.QueryRow(`SELECT count(*) FROM schema_meta WHERE key='host_shutdown_base_schema'`).Scan(&otherMarker); err != nil || otherMarker != 0 {
		return sgError(domain.CodeConflict, "host shutdown checkpoint requires reconciliation")
	}
	var raw string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&raw); err != nil {
		return err
	}
	base, err := parseSchemaVersion(raw)
	if err != nil || (base >= projectPortRecoverySchemaVersion && base != projectRetiredDataGCSchemaVersion) {
		return sgError(domain.CodeUnknownState, "project port recovery base schema differs")
	}
	if _, err := s.db.Exec(`INSERT INTO schema_meta(key,value) VALUES(?,?)`, projectPortRecoveryBaseKey, raw); err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version'`, projectPortRecoverySchemaVersion)
	return err
}

func (s *Store) releaseProjectPortRecoverySchemaLocked() error {
	var raw string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, projectPortRecoveryBaseKey).Scan(&raw); err != nil {
		return err
	}
	base, err := parseSchemaVersion(raw)
	if err != nil || (base >= projectPortRecoverySchemaVersion && base != projectRetiredDataGCSchemaVersion) {
		return sgError(domain.CodeUnknownState, "invalid project port recovery base schema")
	}
	result, err := s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version' AND value=?`, raw, projectPortRecoverySchemaVersion)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return sgError(domain.CodeUnknownState, "project port recovery schema changed")
	}
	_, err = s.db.Exec(`DELETE FROM schema_meta WHERE key=?`, projectPortRecoveryBaseKey)
	return err
}

func (p ProjectPortRecoveryPlan) digest() string {
	raw, _ := json.Marshal(p)
	return securitygroupHash(raw)
}

func (r ProjectPortRecoveryRequest) valid() bool {
	return r.VMID != "" && r.UUID != "" && r.Version > 0 && r.SubnetVersion > 0 && r.VPCVersion > 0 && (r.Action == "connect" || r.Action == "disconnect") && strings.TrimSpace(r.Token) != "" && len(r.Token) <= 256
}

func (s *Store) projectPortPlanLocked(id string) (ProjectPortRecoveryPlan, error) {
	var p ProjectPortRecoveryPlan
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='project_port_plan'`, id).Scan(&raw); err != nil {
		return p, err
	}
	if json.Unmarshal([]byte(raw), &p) != nil || !p.Request.valid() || !projectPortBootID.MatchString(p.BootID) || p.Before.Validate() != nil || p.Before.Binding.LinkDown == (p.Request.Action == "disconnect") {
		return p, sgError(domain.CodeUnknownState, "invalid original project port recovery plan")
	}
	return p, nil
}

func (s *Store) PrepareProjectPortRecovery(r ProjectPortRecoveryRequest, before securitygroup.LinkSnapshot, bootID string) (domain.Operation, ProjectPortRecoveryPlan, bool, error) {
	var op domain.Operation
	var plan ProjectPortRecoveryPlan
	if !r.valid() || s.project == nil {
		return op, plan, false, sgError(domain.CodeUsage, "project port recovery identity and versions required")
	}
	raw, _ := json.Marshal(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, plan, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	prior, err := s.getOperationByClientTokenLocked(r.Token)
	if err == nil {
		if err = matchExistingOp(prior, OpProjectPortRecovery, r.VMID, string(raw)); err != nil {
			return prior, plan, true, err
		}
		plan, err = s.projectPortPlanLocked(prior.OperationID)
		return prior, plan, true, err
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, plan, false, err
	}
	if !projectPortBootID.MatchString(bootID) || before.Validate() != nil || before.Binding.LinkDown == (r.Action == "disconnect") {
		return op, plan, false, sgError(domain.CodeOwnership, "original native port state differs")
	}
	vm, fence, err := s.backupVMAndFenceLocked(r.VMID)
	if err != nil {
		return op, plan, false, err
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	binding := before.Binding
	if vm.Version != r.Version || vm.LibvirtUUID != r.UUID || vm.State != domain.VmActive || vm.SubnetID == "" ||
		binding.VMID != vm.VmID || binding.UUID != vm.LibvirtUUID || binding.Version != vm.Version ||
		binding.Name != name || binding.NodeID == "" || (vm.NodeID != "" && binding.NodeID != vm.NodeID) || !strings.EqualFold(binding.MAC, vm.Mac) || binding.IPv4 != vm.IP ||
		binding.Network != "network:"+vm.NetworkName || before.RuntimePortID == "" {
		return op, plan, false, sgError(domain.CodeOwnership, "project port VM identity or version differs")
	}
	if fence != "" {
		return op, plan, false, sgError(domain.CodeConflict, "project port VM is fenced")
	}
	var busy int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE status IN ('pending','running','blocked')`).Scan(&busy); err != nil {
		return op, plan, false, err
	}
	if busy != 0 {
		return op, plan, false, sgError(domain.CodeConflict, "unfinished operation requires reconciliation")
	}
	state, err := s.projectNetworksLocked()
	if err != nil {
		return op, plan, false, err
	}
	subnet, ok := state[vm.SubnetID]
	if !ok || subnet.VPCID == "" || subnet.Version != r.SubnetVersion {
		return op, plan, false, sgError(domain.CodeOCC, "project subnet version differs")
	}
	vpc, ok := state[subnet.VPCID]
	if !ok || vpc.Version != r.VPCVersion {
		return op, plan, false, sgError(domain.CodeOCC, "project VPC version differs")
	}
	plan = ProjectPortRecoveryPlan{Request: r, BootID: bootID, VM: vm, Subnet: subnet, VPC: vpc, Before: before}
	now := float64(time.Now().UnixNano()) / 1e9
	op = domain.Operation{OperationID: fmt.Sprintf("op-port-recovery-%d", time.Now().UnixNano()), OpType: OpProjectPortRecovery, VmID: r.VMID, Status: domain.OpRunning, Stage: projectPortPrepared, CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &r.Version, ClientToken: r.Token, Payload: string(raw)}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,client_token,payload) VALUES(?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), r.VMID, string(op.Status), op.Stage, now, now, r.Version, r.Token, op.Payload); err != nil {
		return op, plan, false, err
	}
	if err = s.appendLiveAuditLocked(op.OperationID, "project_port_plan", plan); err != nil {
		return op, plan, false, err
	}
	res, err := s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=? AND version=? AND fencing_op_id IS NULL`, op.OperationID, r.VMID, r.Version)
	if err != nil {
		return op, plan, false, err
	}
	if count, _ := res.RowsAffected(); count != 1 {
		return op, plan, false, sgError(domain.CodeConflict, "project port fence changed")
	}
	if err = s.fenceProjectPortRecoverySchemaLocked(); err != nil {
		return op, plan, false, err
	}
	return op, plan, false, s.sgCommitLocked()
}

func (s *Store) checkProjectPortLocked(id string) (domain.Operation, ProjectPortRecoveryPlan, error) {
	op, err := s.getOperationLocked(id)
	var p ProjectPortRecoveryPlan
	if err != nil {
		return op, p, err
	}
	var schema int
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&schema); err != nil || schema != projectPortRecoverySchemaVersion {
		return op, p, sgError(domain.CodeUnknownState, "project port recovery schema fence changed")
	}
	if _, err := s.projectPortRecoveryBaseLocked(); err != nil {
		return op, p, err
	}
	p, err = s.projectPortPlanLocked(id)
	if err != nil {
		return op, p, err
	}
	raw, _ := json.Marshal(p.Request)
	if op.OpType != OpProjectPortRecovery || op.VmID != p.VM.VmID || op.Payload != string(raw) || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, p, sgError(domain.CodeConflict, "original project port intent is not active")
	}
	vm, fence, err := s.backupVMAndFenceLocked(op.VmID)
	if err != nil {
		return op, p, err
	}
	if fence != id || !reflect.DeepEqual(vm, p.VM) {
		return op, p, sgError(domain.CodeOCC, "project port VM or fence changed")
	}
	state, err := s.projectNetworksLocked()
	if err != nil {
		return op, p, err
	}
	if !reflect.DeepEqual(state[p.Subnet.ID], p.Subnet) || !reflect.DeepEqual(state[p.VPC.ID], p.VPC) {
		return op, p, sgError(domain.CodeOCC, "project port network changed")
	}
	return op, p, nil
}

func (s *Store) BeginProjectPortRecovery(id string) (ProjectPortRecoveryPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return ProjectPortRecoveryPlan{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, err := s.checkProjectPortLocked(id)
	if err != nil {
		return p, err
	}
	if op.Stage != projectPortPrepared || op.Status != domain.OpRunning {
		return p, sgError(domain.CodeConflict, "project port RPC already dispatched")
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, projectPortCalling, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return p, err
	}
	return p, s.sgCommitLocked()
}

// ResolveUndispatchedProjectPortRecovery atomically closes an intent that has
// never crossed the native RPC dispatch boundary.
func (s *Store) ResolveUndispatchedProjectPortRecovery(id, bootID string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, plan, err := s.checkProjectPortLocked(id)
	if err != nil {
		return op, err
	}
	if op.Stage != projectPortPrepared || bootID != plan.BootID {
		return op, sgError(domain.CodeUnknownState, "project port RPC may have been dispatched")
	}
	if _, err = s.db.Exec(`UPDATE vms SET version=version+1,fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=?`, op.VmID, id); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status='resolved',stage='done',updated_at=? WHERE operation_id=?`, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return op, err
	}
	if err = s.releaseProjectPortRecoverySchemaLocked(); err != nil {
		return op, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, err
	}
	return s.getOperationLocked(id)
}

// ResolveColdProjectPortRecovery records the observed cold state after the
// original libvirt server has disappeared with the previous host boot.
func (s *Store) ResolveColdProjectPortRecovery(id string, proof ProjectPortColdProof) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, plan, err := s.checkProjectPortLocked(id)
	if err != nil {
		return op, err
	}
	name := plan.VM.LibvirtName
	if name == "" {
		name = plan.VM.Name
	}
	if s.project == nil || s.project.MaxVMs != 1 || op.Status != domain.OpBlocked || (op.Stage != projectPortPrepared && op.Stage != projectPortCalling && op.Stage != projectPortAck) ||
		!projectPortBootID.MatchString(proof.BootID) || proof.BootID == plan.BootID || proof.HostUUID != s.project.HostUUID || !proof.FirewallAbsent ||
		!proof.Port.Matches(plan.VM.LibvirtUUID, name, plan.Before.PersistentSHA256) {
		return op, sgError(domain.CodeUnknownState, "changed host boot and exact cold port proof required")
	}
	var otherVMs int
	if err := s.db.QueryRow(`SELECT count(*) FROM vms WHERE vm_id<>? AND state<>?`, op.VmID, string(domain.VmDestroyed)).Scan(&otherVMs); err != nil || otherVMs != 0 {
		return op, sgError(domain.CodeUnknownState, "another project VM requires reconciliation")
	}
	if err = s.appendLiveAuditLocked(id, "project_port_cold_observed", proof); err != nil {
		return op, err
	}
	result, err := s.db.Exec(`UPDATE vms SET state=?,version=version+1,fencing_op_id=NULL WHERE vm_id=? AND state=? AND version=? AND fencing_op_id=?`, string(domain.VmStopped), op.VmID, string(domain.VmActive), plan.VM.Version, id)
	if err != nil {
		return op, err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return op, sgError(domain.CodeOCC, "project port cold VM state changed")
	}
	if _, err = s.db.Exec(`UPDATE operations SET status='resolved',stage='project_port_cold_resolved',updated_at=? WHERE operation_id=?`, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return op, err
	}
	if err = s.releaseProjectPortRecoverySchemaLocked(); err != nil {
		return op, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, err
	}
	return s.getOperationLocked(id)
}

func (s *Store) AckProjectPortRecovery(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, err := s.checkProjectPortLocked(id)
	if err != nil {
		return err
	}
	if op.Stage == projectPortAck {
		return s.projectPortWitnessLocked(id, p)
	}
	if (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) || op.Stage != projectPortCalling {
		return sgError(domain.CodeConflict, "project port RPC was not dispatched")
	}
	if err = s.appendLiveAuditLocked(id, "project_port_rpc_success", map[string]string{"plan_sha256": p.digest()}); err != nil {
		return err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, projectPortAck, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return err
	}
	return s.sgCommitLocked()
}

// BlockProjectPortRecovery preserves the dispatch stage and the original fence.
func (s *Store) BlockProjectPortRecovery(id string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	if op.OpType != OpProjectPortRecovery || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, sgError(domain.CodeConflict, "original project port operation is not active")
	}
	if op.Status == domain.OpBlocked {
		return op, nil
	}
	_, err = s.db.Exec(`UPDATE operations SET status='blocked',error_code=?,error_message=?,updated_at=? WHERE operation_id=? AND status='running'`, string(domain.CodeUnknownState), "project port outcome unknown; keep original fence", float64(time.Now().UnixNano())/1e9, id)
	if err != nil {
		return op, err
	}
	return s.getOperationLocked(id)
}

func (s *Store) FinishProjectPortRecovery(id string, observed securitygroup.LinkSnapshot) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, err := s.checkProjectPortLocked(id)
	if err != nil {
		return op, err
	}
	if op.Stage != projectPortAck || !observed.Matches(p.Before, p.Request.Action == "disconnect") {
		return op, sgError(domain.CodeUnknownState, "acknowledged project port postimage required")
	}
	if err = s.projectPortWitnessLocked(id, p); err != nil {
		return op, err
	}
	if err = s.appendLiveAuditLocked(id, "project_port_observed", observed); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE vms SET version=version+1,fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=?`, op.VmID, id); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status='succeeded',stage='done',updated_at=? WHERE operation_id=?`, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return op, err
	}
	if err = s.releaseProjectPortRecoverySchemaLocked(); err != nil {
		return op, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, err
	}
	return s.getOperationLocked(id)
}

func (s *Store) projectPortWitnessLocked(id string, p ProjectPortRecoveryPlan) error {
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='project_port_rpc_success'`, id).Scan(&raw); err != nil {
		return err
	}
	var witness map[string]string
	if json.Unmarshal([]byte(raw), &witness) != nil || witness["plan_sha256"] != p.digest() {
		return sgError(domain.CodeUnknownState, "project port RPC witness differs")
	}
	return nil
}
