package store

import (
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

const SGLinkColdPrepared = "sg_link_cold_prepared"
const SGLinkColdCalling = "sg_link_cold_calling"
const SGLinkColdAcknowledged = "sg_link_cold_acknowledged"
const SGLinkColdDone = "sg_link_cold_contained"

type SecurityGroupLinkColdPlan struct {
	Grant    securitygroup.LinkColdProfile `json:"grant"`
	Before   securitygroup.LinkSnapshot    `json:"before"`
	Original SecurityGroupLinkPlan         `json:"original"`
}

func (p SecurityGroupLinkColdPlan) Digest() string {
	raw, _ := json.Marshal(p)
	return securitygroupHash(raw)
}
func (p SecurityGroupLinkColdPlan) Matches(o securitygroup.LinkColdObservation) bool {
	return o.Matches(p.Original.VM.LibvirtUUID, p.Original.Before.Binding.Name, p.Original.Before.PersistentSHA256)
}
func validateLinkCold(g securitygroup.LinkColdProfile, p SecurityGroupLinkPlan, b securitygroup.LinkSnapshot) error {
	if g.Validate() != nil || b.Validate() != nil || p.Request.Action != "connect" || !p.Before.Binding.LinkDown || p.ScopeSHA256 != g.OriginalScopeSHA256 || p.Digest() != g.OriginalPlanSHA256 || p.VM.VmID != g.VMID || p.VM.Version != g.Version || p.Policy.Version != g.PolicyVersion || p.VM.State != domain.VmActive || !p.VM.DataProtected || b.LiveSHA256 != g.LiveSHA256 || b.PersistentSHA256 != g.PersistentSHA256 || g.PersistentSHA256 != p.Before.PersistentSHA256 || b.Binding.LinkDown {
		return sgError(domain.CodeOwnership, "cold containment original authority/current preimage differs")
	}
	old, now := p.Before.Binding, b.Binding
	old.LinkDown = false
	now.LinkDown = false
	if old != now {
		return sgError(domain.CodeOwnership, "cold containment port identity differs")
	}
	// Deliberately bounded: no other policy participant or allow rule may depend
	// on the runtime being stopped. Stale closed bindings remain fenced by normal
	// rebind admission; this does not implement policy withdrawal or IP release.
	if len(p.Policy.Bindings) != 1 || p.Policy.Bindings[0].VMID != g.VMID || len(p.Policy.Policy.Ports) != 1 || p.Policy.Policy.Ports[0].ID != g.VMID {
		return sgError(domain.CodePolicyDeny, "cold containment requires sole policy participant")
	}
	for _, group := range p.Policy.Policy.Groups {
		if len(group.Ingress) != 0 || len(group.Egress) != 0 {
			return sgError(domain.CodePolicyDeny, "cold containment requires default deny")
		}
	}
	return nil
}
func (s *Store) linkColdPlanLocked(id string) (SecurityGroupLinkColdPlan, error) {
	var p SecurityGroupLinkColdPlan
	var raw string
	var n int
	if e := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event='sg_link_cold_plan'`, id).Scan(&n); e != nil {
		return p, e
	}
	if n != 1 {
		return p, sgError(domain.CodeUnknownState, "exact original cold subplan required")
	}
	if e := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='sg_link_cold_plan'`, id).Scan(&raw); e != nil {
		return p, e
	}
	if json.Unmarshal([]byte(raw), &p) != nil {
		return p, sgError(domain.CodeUnknownState, "invalid cold subplan")
	}
	return p, validateLinkCold(p.Grant, p.Original, p.Before)
}
func (s *Store) checkLinkColdLocked(id string) (domain.Operation, SecurityGroupLinkColdPlan, error) {
	op, original, e := s.checkLinkLocked(id)
	var p SecurityGroupLinkColdPlan
	if e != nil {
		return op, p, e
	}
	p, e = s.linkColdPlanLocked(id)
	if e != nil {
		return op, p, e
	}
	if p.Grant.OperationID != id || !reflect.DeepEqual(original, p.Original) {
		return op, p, sgError(domain.CodeOwnership, "cold original plan changed")
	}
	if op.Stage != SGLinkColdPrepared && op.Stage != SGLinkColdCalling && op.Stage != SGLinkColdAcknowledged {
		return op, p, sgError(domain.CodeConflict, "original intent is not in cold containment")
	}
	return op, p, s.linkWitnessPayloadLocked(op, original)
}

// Immutable subplan read also supports terminal same-grant replay without host IO.
func (s *Store) SecurityGroupLinkColdPlan(id string) (SecurityGroupLinkColdPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.linkColdPlanLocked(id)
}
func (s *Store) CheckSecurityGroupLinkCold(id string) (SecurityGroupLinkColdPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, e := s.db.Exec(`BEGIN`); e != nil {
		return SecurityGroupLinkColdPlan{}, e
	}
	defer s.db.Exec(`ROLLBACK`)
	_, p, e := s.checkLinkColdLocked(id)
	return p, e
}
func (s *Store) PrepareSecurityGroupLinkCold(g securitygroup.LinkColdProfile, b securitygroup.LinkSnapshot) (SecurityGroupLinkColdPlan, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var p SecurityGroupLinkColdPlan
	if _, e := s.db.Exec(`BEGIN IMMEDIATE`); e != nil {
		return p, false, e
	}
	defer s.db.Exec(`ROLLBACK`)
	op, original, e := s.checkLinkLocked(g.OperationID)
	if e != nil {
		return p, false, e
	}
	if op.Stage == SGLinkColdPrepared || op.Stage == SGLinkColdCalling || op.Stage == SGLinkColdAcknowledged {
		_, p, e = s.checkLinkColdLocked(g.OperationID)
		if e == nil && p.Grant != g {
			e = sgError(domain.CodeOwnership, "cold grant changed")
		}
		return p, true, e
	}
	if op.Status != domain.OpBlocked || op.Stage != SGLinkAcknowledged {
		return p, false, sgError(domain.CodeUnknownState, "cold containment needs original blocked acknowledged connect")
	}
	if e = s.linkWitnessLocked(op, original); e != nil {
		return p, false, e
	}
	if e = validateLinkCold(g, original, b); e != nil {
		return p, false, e
	}
	var count int
	if e = s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event='sg_link_cold_plan'`, g.OperationID).Scan(&count); e != nil {
		return p, false, e
	}
	if count != 0 {
		return p, false, sgError(domain.CodeConflict, "cold subplan already exists")
	}
	p = SecurityGroupLinkColdPlan{Grant: g, Before: b, Original: original}
	raw, _ := json.Marshal(p)
	now := float64(time.Now().UnixNano()) / 1e9
	if _, e = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,'sg_link_cold_plan',?,?)`, g.OperationID, string(raw), now); e != nil {
		return p, false, e
	}
	if _, e = s.db.Exec(`UPDATE operations SET status='running',stage=?,updated_at=? WHERE operation_id=?`, SGLinkColdPrepared, now, g.OperationID); e != nil {
		return p, false, e
	}
	return p, false, s.sgCommitLocked()
}
func (s *Store) BeginSecurityGroupLinkColdStop(id string) (SecurityGroupLinkColdPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var p SecurityGroupLinkColdPlan
	if _, e := s.db.Exec(`BEGIN IMMEDIATE`); e != nil {
		return p, e
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, e := s.checkLinkColdLocked(id)
	if e != nil {
		return p, e
	}
	if op.Status != domain.OpRunning || op.Stage != SGLinkColdPrepared {
		return p, sgError(domain.CodeConflict, "cold stop already crossed; observe original only")
	}
	if _, e = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, SGLinkColdCalling, float64(time.Now().UnixNano())/1e9, id); e != nil {
		return p, e
	}
	return p, s.sgCommitLocked()
}
func (s *Store) linkColdWitnessLocked(op domain.Operation, p SecurityGroupLinkColdPlan) error {
	if op.Stage != SGLinkColdAcknowledged {
		return sgError(domain.CodeUnknownState, "successful cold stop witness required")
	}
	var n int
	var raw string
	if e := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event='sg_link_cold_stop_success'`, op.OperationID).Scan(&n); e != nil {
		return e
	}
	if n != 1 {
		return sgError(domain.CodeUnknownState, "exactly one cold stop witness required")
	}
	if e := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='sg_link_cold_stop_success'`, op.OperationID).Scan(&raw); e != nil {
		return e
	}
	var w map[string]string
	if json.Unmarshal([]byte(raw), &w) != nil || w["plan_sha256"] != p.Digest() || w["rpc"] != "Destroy success" {
		return sgError(domain.CodeUnknownState, "cold stop witness differs")
	}
	return nil
}
func (s *Store) RecordSecurityGroupLinkColdStop(id, digest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, e := s.db.Exec(`BEGIN IMMEDIATE`); e != nil {
		return e
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, e := s.checkLinkColdLocked(id)
	if e != nil {
		return e
	}
	if digest != p.Digest() {
		return sgError(domain.CodeOwnership, "cold stop witness plan differs")
	}
	if op.Stage == SGLinkColdAcknowledged {
		return s.linkColdWitnessLocked(op, p)
	}
	if op.Stage != SGLinkColdCalling {
		return sgError(domain.CodeConflict, "cold stop not dispatched")
	}
	raw, _ := json.Marshal(map[string]string{"plan_sha256": digest, "rpc": "Destroy success"})
	now := float64(time.Now().UnixNano()) / 1e9
	if _, e = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,'sg_link_cold_stop_success',?,?)`, id, string(raw), now); e != nil {
		return e
	}
	if _, e = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, SGLinkColdAcknowledged, now, id); e != nil {
		return e
	}
	return s.sgCommitLocked()
}
func (s *Store) CheckSecurityGroupLinkColdWitness(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, e := s.db.Exec(`BEGIN`); e != nil {
		return e
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, e := s.checkLinkColdLocked(id)
	if e != nil {
		return e
	}
	return s.linkColdWitnessLocked(op, p)
}

// Caller holds the host policy lease through this exact cold observation and
// commit. Only state/version change; DATA, reservations and policy history stay.
func (s *Store) FinishSecurityGroupLinkCold(id, grantSHA string, o securitygroup.LinkColdObservation) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	if _, e := s.db.Exec(`BEGIN IMMEDIATE`); e != nil {
		return op, e
	}
	defer s.db.Exec(`ROLLBACK`)
	op, p, e := s.checkLinkColdLocked(id)
	if e != nil {
		return op, e
	}
	d, e := p.Grant.Digest()
	if e != nil || d != grantSHA {
		return op, sgError(domain.CodeOwnership, "cold completion authority differs")
	}
	if e = s.linkColdWitnessLocked(op, p); e != nil {
		return op, e
	}
	if !p.Matches(o) {
		return op, sgError(domain.CodeUnknownState, "exact cold containment observation required")
	}
	proof, _ := json.Marshal(map[string]any{"observation": o, "plan_sha256": p.Digest()})
	now := float64(time.Now().UnixNano()) / 1e9
	if _, e = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,'sg_link_cold_observed',?,?)`, id, string(proof), now); e != nil {
		return op, e
	}
	result, e := s.db.Exec(`UPDATE vms SET state='stopped',version=version+1,fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=? AND version=?`, op.VmID, id, p.Original.VM.Version)
	if e != nil {
		return op, e
	}
	n, e := result.RowsAffected()
	if e != nil || n != 1 {
		return op, fmt.Errorf("cold containment VM OCC differs")
	}
	if _, e = s.db.Exec(`UPDATE operations SET status='resolved',stage=?,updated_at=? WHERE operation_id=?`, SGLinkColdDone, now, id); e != nil {
		return op, e
	}
	if e = s.sgCommitLocked(); e != nil {
		return op, e
	}
	op.Status = domain.OpResolved
	op.Stage = SGLinkColdDone
	op.UpdatedAt = now
	return op, nil
}
