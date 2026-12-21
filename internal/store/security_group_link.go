package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

const OpSecurityGroupLink domain.OpType = "security_group_link"
const SGLinkPrepared = "sg_link_prepared"
const SGLinkCalling = "sg_link_calling"
const SGLinkAcknowledged = "sg_link_acknowledged"

type SecurityGroupLinkPlan struct {
	Request     securitygroup.LinkRequest  `json:"request"`
	ScopeSHA256 string                     `json:"server_scope_sha256"`
	VM          domain.VmRecord            `json:"vm"`
	Grant       securitygroup.IPGrant      `json:"grant"`
	Policy      SecurityGroupState         `json:"policy"`
	Before      securitygroup.LinkSnapshot `json:"before"`
}

func (p SecurityGroupLinkPlan) Digest() string {
	raw, _ := json.Marshal(p)
	return securitygroupHash(raw)
}
func securitygroupHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Store) linkPlanLocked(id string) (SecurityGroupLinkPlan, error) {
	var p SecurityGroupLinkPlan
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='sg_link_plan'`, id).Scan(&raw); err != nil {
		return p, err
	}
	if json.Unmarshal([]byte(raw), &p) != nil || p.Request.Validate() != nil || p.Before.Validate() != nil {
		return p, sgError(domain.CodeUnknownState, "invalid original SG link plan")
	}
	return p, nil
}
func (s *Store) SecurityGroupLinkPlan(id string) (SecurityGroupLinkPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.linkPlanLocked(id)
}

func (s *Store) PrepareSecurityGroupLink(r securitygroup.LinkRequest, profile securitygroup.ServerProfile, before securitygroup.LinkSnapshot) (domain.Operation, SecurityGroupLinkPlan, bool, error) {
	var op domain.Operation
	var plan SecurityGroupLinkPlan
	if err := r.Validate(); err != nil {
		return op, plan, false, sgError(domain.CodeUsage, err.Error())
	}
	scope, err := profile.Digest()
	if err != nil || profile.Schema != 2 {
		return op, plan, false, sgError(domain.CodePolicyDeny, "explicit schema2 native port scope required")
	}
	allowed := false
	for _, id := range profile.PortVMIDs {
		if id == r.VMID {
			allowed = true
		}
	}
	if !allowed || s.Path() != profile.Journal {
		return op, plan, false, sgError(domain.CodePolicyDeny, "native port scope differs")
	}
	raw, _ := json.Marshal(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, plan, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	prior, err := s.getOperationByClientTokenLocked(r.Token)
	if err == nil {
		if err = matchExistingOp(prior, OpSecurityGroupLink, r.VMID, string(raw)); err != nil {
			return prior, plan, true, err
		}
		plan, err = s.linkPlanLocked(prior.OperationID)
		if err == nil && plan.ScopeSHA256 != scope {
			err = sgError(domain.CodeOwnership, "native port original scope differs")
		}
		return prior, plan, true, err
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, plan, false, err
	}
	if err = before.Validate(); err != nil {
		return op, plan, false, sgError(domain.CodeUsage, err.Error())
	}
	vm, fence, err := s.backupVMAndFenceLocked(r.VMID)
	if err != nil {
		return op, plan, false, err
	}
	if vm.Version != r.Version || before.Binding.Version != r.Version {
		return op, plan, false, sgError(domain.CodeOCC, "native port VM version differs")
	}
	if fence != "" {
		return op, plan, false, sgError(domain.CodeConflict, "native port VM already fenced")
	}
	var busy int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE (vm_id=? OR op_type='security_group') AND status IN ('pending','running','blocked')`, r.VMID).Scan(&busy); err != nil {
		return op, plan, false, err
	}
	if busy != 0 {
		return op, plan, false, sgError(domain.CodeConflict, "native port has an existing intent")
	}
	receipt, err := s.ipReservationLocked(r.VMID)
	if err != nil {
		return op, plan, false, err
	}
	if receipt == nil {
		return op, plan, false, sgError(domain.CodeOwnership, "native port needs committed IP reservation")
	}
	grant := receipt.Grant
	found := false
	for _, g := range profile.Grants {
		if g == grant {
			found = true
		}
	}
	if !found {
		return op, plan, false, sgError(domain.CodeOwnership, "native port reservation scope differs")
	}
	if err = s.checkIPReservationLocked(vm); err != nil {
		return op, plan, false, err
	}
	state, err := s.securityGroupStateLocked()
	if err != nil {
		return op, plan, false, err
	}
	if state.Version != r.PolicyVersion {
		return op, plan, false, sgError(domain.CodeOCC, "native port policy version differs")
	}
	b := before.Binding
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if vm.State != domain.VmActive || !vm.DataProtected || b.VMID != vm.VmID || b.UUID != vm.LibvirtUUID || b.Name != name || b.NodeID != vm.NodeID || b.MAC != vm.Mac || b.IPv4 != vm.IP || b.Network != grant.Network || b.LinkDown == r.DesiredDown() {
		return op, plan, false, sgError(domain.CodeOwnership, "native port original identity/state differs or already desired")
	}
	enrolled := false
	for _, old := range state.Bindings {
		if old.VMID == b.VMID {
			old.Version = b.Version
			old.LinkDown = b.LinkDown
			if old == b {
				enrolled = true
			}
		}
	}
	if !enrolled {
		return op, plan, false, sgError(domain.CodeOwnership, "native port is not bound to committed policy")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	op = domain.Operation{OperationID: fmt.Sprintf("op-link-%d", time.Now().UnixNano()), OpType: OpSecurityGroupLink, VmID: r.VMID, Status: domain.OpRunning, Stage: SGLinkPrepared, CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &r.Version, ClientToken: r.Token, Payload: string(raw)}
	plan = SecurityGroupLinkPlan{Request: r, ScopeSHA256: scope, VM: vm, Grant: grant, Policy: state, Before: before}
	if err = s.fenceSecurityGroupSchemaLocked(); err != nil {
		return op, plan, false, err
	}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,client_token,payload) VALUES(?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), r.VMID, string(op.Status), op.Stage, now, now, r.Version, r.Token, op.Payload); err != nil {
		return op, plan, false, err
	}
	data, _ := json.Marshal(plan)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, op.OperationID, "sg_link_plan", string(data), now); err != nil {
		return op, plan, false, err
	}
	if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, op.OperationID, r.VMID); err != nil {
		return op, plan, false, err
	}
	return op, plan, false, s.sgCommitLocked()
}

func (s *Store) checkLinkLocked(id string) (domain.Operation, SecurityGroupLinkPlan, error) {
	op, err := s.getOperationLocked(id)
	var p SecurityGroupLinkPlan
	if err != nil {
		return op, p, err
	}
	p, err = s.linkPlanLocked(id)
	if err != nil {
		return op, p, err
	}
	raw, _ := json.Marshal(p.Request)
	if op.OpType != OpSecurityGroupLink || op.VmID != p.VM.VmID || op.Payload != string(raw) || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, p, sgError(domain.CodeConflict, "original native port intent is not active")
	}
	current, fence, err := s.backupVMAndFenceLocked(op.VmID)
	if err != nil {
		return op, p, err
	}
	if fence != id || !reflect.DeepEqual(current, p.VM) {
		return op, p, sgError(domain.CodeOCC, "original native port snapshot/fence changed")
	}
	state, err := s.securityGroupStateLocked()
	if err != nil {
		return op, p, err
	}
	if !reflect.DeepEqual(state, p.Policy) {
		return op, p, sgError(domain.CodeOCC, "original native port policy changed")
	}
	return op, p, s.checkIPReservationLocked(current)
}
func (s *Store) CheckSecurityGroupLink(id string) (SecurityGroupLinkPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return SecurityGroupLinkPlan{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	_, p, err := s.checkLinkLocked(id)
	return p, err
}

// The worker crosses this CAS once, immediately before the single native RPC.
func (s *Store) BeginSecurityGroupLinkRPC(id string) (SecurityGroupLinkPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return SecurityGroupLinkPlan{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, err := s.checkLinkLocked(id)
	if err != nil {
		return p, err
	}
	if op.Stage != SGLinkPrepared || op.Status != domain.OpRunning {
		return p, sgError(domain.CodeConflict, "native RPC already crossed; observe original intent")
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, SGLinkCalling, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return p, err
	}
	return p, s.sgCommitLocked()
}

// Only a successful synchronous RPC acknowledgement is a completion witness.
// Errors/missing replies cannot be promoted by a matching XML observation.
func (s *Store) RecordSecurityGroupLinkSuccess(id, planSHA string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, err := s.checkLinkLocked(id)
	if err != nil {
		return err
	}
	if p.Digest() != planSHA {
		return sgError(domain.CodeOwnership, "native RPC witness plan differs")
	}
	if op.Stage == SGLinkAcknowledged {
		return s.linkWitnessLocked(op, p)
	}
	if op.Stage != SGLinkCalling {
		return sgError(domain.CodeConflict, "native RPC was not dispatched")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	raw, _ := json.Marshal(map[string]string{"plan_sha256": planSHA, "rpc": "UpdateDeviceFlags LIVE success"})
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, "sg_link_rpc_success", string(raw), now); err != nil {
		return err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, SGLinkAcknowledged, now, id); err != nil {
		return err
	}
	return s.sgCommitLocked()
}
func (s *Store) BlockSecurityGroupLink(id string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	if op.OpType != OpSecurityGroupLink {
		return op, sgError(domain.CodeOwnership, "not a native port intent")
	}
	if op.Status == domain.OpBlocked {
		return op, nil
	}
	if op.Status != domain.OpRunning {
		return op, sgError(domain.CodeConflict, "native port intent is terminal")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	_, err = s.db.Exec(`UPDATE operations SET status='blocked',error_code=?,error_message=?,updated_at=? WHERE operation_id=? AND status='running'`, string(domain.CodeUnknownState), "native port outcome unknown; keep original fence", now, id)
	if err == nil {
		return s.getOperationLocked(id)
	}
	return op, err
}

// Caller MUST hold the inherited host policy mutex through host observation
// and commit. Undispatched uses only the atomic prepared-vs-BeginRPC SQLite CAS;
// any queued child then loses its RPC grant. Neither path authorizes a retry.
func (s *Store) FinishSecurityGroupLink(id, kind string, observed securitygroup.LinkSnapshot) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, err := s.checkLinkLocked(id)
	if err != nil {
		return op, err
	}
	switch kind {
	case "undispatched":
		if op.Stage != SGLinkPrepared {
			return op, sgError(domain.CodeUnknownState, "native RPC may still be pending")
		}
	case "desired", "before":
		if err = s.linkWitnessLocked(op, p); err != nil {
			return op, err
		}
		down := p.Request.DesiredDown()
		if kind == "before" {
			down = p.Before.Binding.LinkDown
		}
		if !observed.Matches(p.Before, down) {
			return op, sgError(domain.CodeUnknownState, "native port observation differs")
		}
	default:
		return op, sgError(domain.CodeUsage, "invalid native port resolution")
	}
	status := domain.OpResolved
	if kind == "desired" {
		status = domain.OpSucceeded
	}
	now := float64(time.Now().UnixNano()) / 1e9
	proof, _ := json.Marshal(map[string]any{"kind": kind, "observation": observed, "plan_sha256": p.Digest()})
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, "sg_link_observed", string(proof), now); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE vms SET version=version+1,fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=?`, op.VmID, id); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage='done',updated_at=? WHERE operation_id=?`, string(status), now, id); err != nil {
		return op, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, err
	}
	op.Status = status
	op.Stage = "done"
	op.UpdatedAt = now
	return op, nil
}

func (s *Store) linkWitnessLocked(op domain.Operation, p SecurityGroupLinkPlan) error {
	if op.Stage != SGLinkAcknowledged {
		return sgError(domain.CodeUnknownState, "successful native RPC witness required")
	}
	return s.linkWitnessPayloadLocked(op, p)
}

// Payload-only check is private to the explicitly journaled cold subprotocol.
// Ordinary completion still requires the original acknowledged stage above.
func (s *Store) linkWitnessPayloadLocked(op domain.Operation, p SecurityGroupLinkPlan) error {
	id := op.OperationID
	var count int
	var raw string
	if err := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event='sg_link_rpc_success'`, id).Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return sgError(domain.CodeUnknownState, "exactly one successful native RPC witness required")
	}
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='sg_link_rpc_success'`, id).Scan(&raw); err != nil {
		return err
	}
	var witness map[string]string
	if count != 1 || json.Unmarshal([]byte(raw), &witness) != nil || witness["plan_sha256"] != p.Digest() || witness["rpc"] != "UpdateDeviceFlags LIVE success" {
		return sgError(domain.CodeUnknownState, "native RPC witness history differs")
	}
	return nil
}

// CheckSecurityGroupLinkWitness rejects absent/corrupt success history before
// recovery reaches any native observation or policy lease.
func (s *Store) CheckSecurityGroupLinkWitness(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, err := s.checkLinkLocked(id)
	if err != nil {
		return err
	}
	return s.linkWitnessLocked(op, p)
}
