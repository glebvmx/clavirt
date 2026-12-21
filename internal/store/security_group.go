package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

const OpSecurityGroup domain.OpType = "security_group"
const sgPrepared = "security_group_prepared"
const sgApplying = "security_group_applying"

// SecurityGroupState is reconstructed from committed append-only audit events.
// It is not a cache or an independent queue/database. Version zero means absent.
type SecurityGroupState struct {
	Version     int                     `json:"version"`
	OperationID string                  `json:"operation_id,omitempty"`
	Policy      securitygroup.Policy    `json:"policy"`
	Bindings    []securitygroup.Binding `json:"bindings"`
}

type SecurityGroupPlan struct {
	ScopeSHA256 string                  `json:"server_scope_sha256,omitempty"`
	Request     securitygroup.Request   `json:"request"`
	Desired     securitygroup.Plan      `json:"desired"`
	Before      SecurityGroupState      `json:"before"`
	Bindings    []securitygroup.Binding `json:"bindings"`
	VMs         []domain.VmRecord       `json:"vms"`
}

func sgError(code domain.Code, text string) error { return &policy.Error{Code: code, Message: text} }

func (s *Store) securityGroupStateLocked() (SecurityGroupState, error) {
	var out SecurityGroupState
	var raw string
	var commits, states int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=? AND status='succeeded'`, string(OpSecurityGroup)).Scan(&commits); err != nil {
		return out, err
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM operation_audit a JOIN operations o ON o.operation_id=a.operation_id WHERE a.event='security_group_state' AND o.op_type=? AND o.status='succeeded'`, string(OpSecurityGroup)).Scan(&states); err != nil {
		return out, err
	}
	if states != commits {
		return out, sgError(domain.CodeUnknownState, "SG commit/state history is incomplete")
	}
	err := s.db.QueryRow(`SELECT a.payload FROM operation_audit a JOIN operations o ON o.operation_id=a.operation_id WHERE a.event='security_group_state' AND o.op_type=? AND o.status='succeeded' ORDER BY a.id DESC LIMIT 1`, string(OpSecurityGroup)).Scan(&raw)
	if err == sql.ErrNoRows {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if json.Unmarshal([]byte(raw), &out) != nil || out.Version != commits || out.OperationID == "" {
		return out, sgError(domain.CodeUnknownState, "invalid SG committed state")
	}
	return out, nil
}

func (s *Store) SecurityGroupsState() (SecurityGroupState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.securityGroupStateLocked()
}

func (s *Store) securityGroupPlanLocked(id string) (SecurityGroupPlan, error) {
	var p SecurityGroupPlan
	var raw string
	err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='security_group_plan'`, id).Scan(&raw)
	if err != nil {
		return p, err
	}
	if json.Unmarshal([]byte(raw), &p) != nil {
		return p, sgError(domain.CodeUnknownState, "invalid SG plan")
	}
	return p, nil
}

func (s *Store) SecurityGroupPlan(id string) (SecurityGroupPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.securityGroupPlanLocked(id)
}

// CheckSecurityGroupIntent is a consistent read-only authority check used
// around kernel observation/effects. It never releases a participant fence.
func (s *Store) CheckSecurityGroupIntent(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	p, err := s.securityGroupPlanLocked(id)
	if err != nil {
		return err
	}
	return s.validateSGPlanLocked(op, p)
}

func (s *Store) sgCommitLocked() error {
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		return err
	}
	_, err := s.db.Exec(`COMMIT`)
	return err
}

// PrepareSecurityGroups atomically binds global OCC, all VM OCC/fences, the
// original request and read-only identities BEFORE any possible host dispatch.
// Existing same-token intents return the original plan without a new claim.
func (s *Store) PrepareSecurityGroups(input securitygroup.Request, observed []securitygroup.Binding) (domain.Operation, SecurityGroupPlan, bool, error) {
	return s.PrepareScopedSecurityGroups(input, observed, "")
}

// PrepareScopedSecurityGroups records the private server authority digest with
// the original intent. It is not accepted from HTTP.
func (s *Store) PrepareScopedSecurityGroups(input securitygroup.Request, observed []securitygroup.Binding, scope string) (domain.Operation, SecurityGroupPlan, bool, error) {
	var op domain.Operation
	var plan SecurityGroupPlan
	if scope != "" && (len(scope) != 64 || strings.Trim(scope, "0123456789abcdef") != "") {
		return op, plan, false, sgError(domain.CodeUsage, "invalid SG server scope digest")
	}
	r, desired, err := securitygroup.Bind(input, observed)
	if err != nil {
		return op, plan, false, sgError(domain.CodeUsage, err.Error())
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
		if prior.OpType != OpSecurityGroup || prior.Payload != string(raw) {
			return prior, plan, true, sgError(domain.CodeConflict, "SG token intent differs")
		}
		plan, err = s.securityGroupPlanLocked(prior.OperationID)
		if err == nil && plan.ScopeSHA256 != scope {
			err = sgError(domain.CodeOwnership, "SG original server scope differs")
		}
		return prior, plan, true, err
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, plan, false, err
	}
	before, err := s.securityGroupStateLocked()
	if err != nil {
		return op, plan, false, err
	}
	if before.Version != r.ExpectedVersion {
		return op, plan, false, sgError(domain.CodeOCC, "SG global version differs")
	}
	var busy int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=? AND status IN ('pending','running','blocked')`, string(OpSecurityGroup)).Scan(&busy); err != nil {
		return op, plan, false, err
	}
	if busy != 0 {
		return op, plan, false, sgError(domain.CodeConflict, "SG original intent still fenced")
	}
	bindings := append([]securitygroup.Binding{}, observed...)
	for i := range bindings {
		for _, port := range desired.Policy.Ports {
			if port.ID == bindings[i].VMID {
				bindings[i].MAC = port.MAC
			}
		}
	}
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].VMID < bindings[j].VMID })
	byID := map[string]securitygroup.Binding{}
	for _, b := range bindings {
		byID[b.VMID] = b
	}
	if r.Rebind {
		if err = securitygroup.ValidateRebind(before.Policy, before.Bindings, desired.Policy, bindings); err != nil {
			return op, plan, false, sgError(domain.CodePolicyDeny, err.Error())
		}
	}
	// Ordinary updates retain strict old native identities. Explicit bounded
	// rebind additionally requires executor/native old-TAP-absent proof.
	for _, old := range before.Bindings {
		b, ok := byID[old.VMID]
		if !ok || b.UUID != old.UUID || b.NodeID != old.NodeID || b.Network != old.Network || (!r.Rebind && (b.Device != old.Device || b.IfIndex != old.IfIndex)) || b.MAC != old.MAC || b.IPv4 != old.IPv4 {
			return op, plan, false, sgError(domain.CodeOwnership, "SG withdrawal/rebind requires closed-port lifecycle")
		}
	}
	oldIDs := map[string]bool{}
	for _, b := range before.Bindings {
		oldIDs[b.VMID] = true
	}
	for _, b := range bindings {
		vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, b.VMID))
		if err != nil {
			return op, plan, false, err
		}
		name := vm.LibvirtName
		if name == "" {
			name = vm.Name
		}
		if vm.Version != b.Version {
			return op, plan, false, sgError(domain.CodeOCC, "SG VM version differs")
		}
		if vm.State != domain.VmActive || !vm.DataProtected || vm.LibvirtUUID != b.UUID || vm.NodeID != b.NodeID || name != b.Name || !strings.EqualFold(vm.Mac, b.MAC) || vm.IP != b.IPv4 {
			return op, plan, false, sgError(domain.CodeOwnership, "SG VM identity/state/address differs")
		}
		if !oldIDs[b.VMID] && !b.LinkDown {
			return op, plan, false, sgError(domain.CodePolicyDeny, "new SG port must already be disconnected")
		}
		var fence string
		var blocked int
		if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, b.VMID).Scan(&fence); err != nil {
			return op, plan, false, err
		}
		if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE vm_id=? AND status='blocked'`, b.VMID).Scan(&blocked); err != nil {
			return op, plan, false, err
		}
		if fence != "" || blocked != 0 {
			return op, plan, false, sgError(domain.CodeConflict, "SG participant has existing fence/blocked intent")
		}
		plan.VMs = append(plan.VMs, vm)
	}
	// Retained and non-participating journal identities remain owners as well.
	rows, err := s.db.Query(`SELECT vm_id,ip,reserved_ip,payload FROM vms`)
	if err != nil {
		return op, plan, false, err
	}
	for rows.Next() {
		var id, payload string
		var ip, reserved sql.NullString
		if err = rows.Scan(&id, &ip, &reserved, &payload); err != nil {
			rows.Close()
			return op, plan, false, err
		}
		var other domain.VmRecord
		if json.Unmarshal([]byte(payload), &other) != nil {
			rows.Close()
			return op, plan, false, sgError(domain.CodeUnknownState, "unreadable peer owner")
		}
		for _, b := range bindings {
			if id != b.VMID && ((ip.Valid && ip.String == b.IPv4) || (reserved.Valid && reserved.String == b.IPv4) || strings.EqualFold(other.Mac, b.MAC)) {
				rows.Close()
				return op, plan, false, sgError(domain.CodeOwnership, "SG address/MAC reserved by another journal owner")
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return op, plan, false, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: OpSecurityGroup, Status: domain.OpRunning, Stage: sgPrepared, CreatedAt: now, UpdatedAt: now, ClientToken: r.Token, Payload: string(raw)}
	plan.ScopeSHA256 = scope
	plan.Request = r
	plan.Desired = desired
	plan.Before = before
	plan.Bindings = bindings
	if err = s.fenceSecurityGroupSchemaLocked(); err != nil {
		return op, plan, false, err
	}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,status,stage,created_at,updated_at,payload,client_token) VALUES(?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), string(op.Status), op.Stage, now, now, op.Payload, r.Token); err != nil {
		return op, plan, false, err
	}
	data, _ := json.Marshal(plan)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, op.OperationID, "security_group_plan", string(data), now); err != nil {
		return op, plan, false, err
	}
	for _, b := range bindings {
		if _, err = s.db.Exec(`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, op.OperationID, b.VMID); err != nil {
			return op, plan, false, err
		}
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, plan, false, err
	}
	return op, plan, false, nil
}

func (s *Store) validateSGPlanLocked(op domain.Operation, p SecurityGroupPlan) error {
	if op.OpType != OpSecurityGroup || op.VmID != "" || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return sgError(domain.CodeConflict, "SG original intent is not active")
	}
	raw, _ := json.Marshal(p.Request)
	if op.Payload != string(raw) {
		return sgError(domain.CodeOwnership, "SG persisted request differs")
	}
	state, err := s.securityGroupStateLocked()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(state, p.Before) {
		return sgError(domain.CodeOCC, "SG previous committed state differs")
	}
	if p.Request.Rebind {
		if err := securitygroup.ValidateRebind(p.Before.Policy, p.Before.Bindings, p.Desired.Policy, p.Bindings); err != nil {
			return sgError(domain.CodeOwnership, err.Error())
		}
	}
	for _, old := range p.VMs {
		vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, old.VmID))
		if err != nil {
			return err
		}
		var fence string
		if err = s.db.QueryRow(`SELECT COALESCE(fencing_op_id,'') FROM vms WHERE vm_id=?`, old.VmID).Scan(&fence); err != nil {
			return err
		}
		if fence != op.OperationID || !reflect.DeepEqual(vm, old) {
			return sgError(domain.CodeOwnership, "SG participant fence/snapshot differs")
		}
	}
	return nil
}

// BeginSecurityGroupApply is a one-way dispatch CAS. Repeated calls NEVER
// authorize a second apply, even for the same token after process loss.
func (s *Store) BeginSecurityGroupApply(id string) (SecurityGroupPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var p SecurityGroupPlan
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return p, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return p, err
	}
	p, err = s.securityGroupPlanLocked(id)
	if err != nil {
		return p, err
	}
	if op.Stage != sgPrepared || op.Status != domain.OpRunning {
		return p, sgError(domain.CodeConflict, "SG dispatch already crossed or blocked; observe original intent")
	}
	if err = s.validateSGPlanLocked(op, p); err != nil {
		return p, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, sgApplying, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return p, err
	}
	return p, s.sgCommitLocked()
}

// BlockSecurityGroups preserves every participant fence and the original error.
func (s *Store) BlockSecurityGroups(id, reason string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	if op.OpType != OpSecurityGroup || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, sgError(domain.CodeConflict, "SG intent not active")
	}
	if op.Status == domain.OpBlocked {
		return op, nil
	}
	now := float64(time.Now().UnixNano()) / 1e9
	_, err = s.db.Exec(`UPDATE operations SET status='blocked',error_code=?,error_message=?,updated_at=? WHERE operation_id=?`, string(domain.CodeUnknownState), reason, now, id)
	if err != nil {
		return op, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, err
	}
	op.Status = domain.OpBlocked
	op.ErrorCode = string(domain.CodeUnknownState)
	op.ErrorMessage = reason
	op.UpdatedAt = now
	return op, err
}

// FinishSecurityGroups must receive a SERVER observation of the original plan:
// desired=observed applied; before=observed old policy plus all new ports closed;
// undispatched=only the still-prepared intent, with no possible host dispatch.
// Only the executor supplies observations; clients cannot post kernel proof.
func (s *Store) FinishSecurityGroups(id, observed, proof string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if (observed != "desired" && observed != "before" && observed != "undispatched") || len(proof) == 0 || len(proof) > 16384 {
		return op, sgError(domain.CodeUsage, "bounded server SG observation required")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	p, err := s.securityGroupPlanLocked(id)
	if err != nil {
		return op, err
	}
	if err = s.validateSGPlanLocked(op, p); err != nil {
		return op, err
	}
	if observed == "undispatched" {
		if op.Stage != sgPrepared {
			return op, sgError(domain.CodeConflict, "SG intent may have dispatched")
		}
	} else if op.Stage != sgApplying {
		return op, sgError(domain.CodeConflict, "SG host observation requires original dispatched intent")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	for _, vm := range p.VMs {
		// Only version/fence change; DATA/retention/identity payload stays bytewise.
		if _, err = s.db.Exec(`UPDATE vms SET version=version+1,fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=?`, vm.VmID, id); err != nil {
			return op, err
		}
	}
	if observed == "desired" {
		state := SecurityGroupState{Version: p.Request.ExpectedVersion + 1, OperationID: id, Policy: p.Desired.Policy, Bindings: p.Bindings}
		raw, _ := json.Marshal(state)
		if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, "security_group_state", string(raw), now); err != nil {
			return op, err
		}
		op.Status = domain.OpSucceeded
	} else {
		op.Status = domain.OpResolved
	}
	observation, _ := json.Marshal(map[string]string{"observed": observed, "proof": proof, "original_error_code": op.ErrorCode, "original_error_message": op.ErrorMessage})
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, "security_group_observed", string(observation), now); err != nil {
		return op, err
	}
	op.Stage = "done"
	op.UpdatedAt = now
	// Keep original errors on recovered terminal intents; audit never erased.
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=? WHERE operation_id=?`, string(op.Status), op.Stage, now, id); err != nil {
		return op, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, err
	}
	return op, nil
}
