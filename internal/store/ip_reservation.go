package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

const OpIPReservation domain.OpType = "ip_reservation"

// IPReservationReceipt is part of the existing append-only operation audit.
// It is neither a cache nor a second allocation database. No release/renumber
// transition is supported by this increment.
type IPReservationReceipt struct {
	Request         securitygroup.IPReservationRequest `json:"request"`
	Grant           securitygroup.IPGrant              `json:"grant"`
	AuthoritySHA256 string                             `json:"authority_sha256"`
	Port            securitygroup.Binding              `json:"port"`
	Before          domain.VmRecord                    `json:"before"`
	After           domain.VmRecord                    `json:"after"`
}

func (s *Store) ipReservationLocked(vmID string) (*IPReservationReceipt, error) {
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE vm_id=? AND op_type=?`, vmID, string(OpIPReservation)).Scan(&count); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, nil
	}
	var receipts int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations o JOIN operation_audit a ON a.operation_id=o.operation_id AND a.event='ip_reservation' WHERE o.vm_id=? AND o.op_type=?`, vmID, string(OpIPReservation)).Scan(&receipts); err != nil {
		return nil, err
	}
	if count != 1 || receipts != 1 {
		return nil, sgError(domain.CodeUnknownState, "IP reservation history is incomplete")
	}
	var raw, payload, status string
	err := s.db.QueryRow(`SELECT a.payload,o.payload,o.status FROM operations o JOIN operation_audit a ON a.operation_id=o.operation_id AND a.event='ip_reservation' WHERE o.vm_id=? AND o.op_type=?`, vmID, string(OpIPReservation)).Scan(&raw, &payload, &status)
	var r IPReservationReceipt
	if err != nil {
		return nil, err
	}
	if count != 1 || status != string(domain.OpSucceeded) || json.Unmarshal([]byte(raw), &r) != nil {
		return nil, sgError(domain.CodeUnknownState, "IP reservation history is incomplete")
	}
	hash, err := r.Grant.Validate()
	request, _ := json.Marshal(r.Request)
	expected := r.Before
	expected.IP = r.Grant.IPv4
	expected.ReservedIP = r.Grant.IPv4
	expected.Version++
	if r.Request.Validate() != nil || !reflect.DeepEqual(expected, r.After) || r.Request.Version != r.Before.Version || r.Before.VmID != vmID || r.Grant.VMID != vmID || r.Before.LibvirtUUID != r.Grant.UUID || r.Before.NodeID != r.Grant.NodeID || r.Before.Mac != r.Grant.MAC {
		return nil, sgError(domain.CodeUnknownState, "IP reservation before/after identity differs")
	}
	if err != nil || hash != r.AuthoritySHA256 || string(request) != payload || r.Request.VMID != vmID || r.After.VmID != vmID || r.After.IP != r.Grant.IPv4 || r.After.ReservedIP != r.Grant.IPv4 || r.After.Version != r.Before.Version+1 {
		return nil, sgError(domain.CodeUnknownState, "IP reservation receipt differs")
	}
	return &r, nil
}

// checkIPReservationLocked preserves the original owner across ordinary writes,
// including quarantine/retention. Caller holds an IMMEDIATE transaction.
func (s *Store) checkIPReservationLocked(vm domain.VmRecord) error {
	rows, err := s.db.Query(`SELECT DISTINCT vm_id FROM operations WHERE op_type=? AND vm_id<>?`, string(OpIPReservation), vm.VmID)
	if err != nil {
		return err
	}
	var owners []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		owners = append(owners, id)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range owners {
		owner, err := s.ipReservationLocked(id)
		if err != nil {
			return err
		}
		if owner == nil {
			return sgError(domain.CodeUnknownState, "missing static owner")
		}
		g := owner.Grant
		if vm.IP == g.IPv4 || vm.ReservedIP == g.IPv4 || strings.EqualFold(vm.Mac, g.MAC) || strings.EqualFold(vm.LibvirtUUID, g.UUID) {
			return sgError(domain.CodeOwnership, "static address/MAC/UUID belongs to another owner")
		}
	}
	r, err := s.ipReservationLocked(vm.VmID)
	if err != nil || r == nil {
		return err
	}
	if vm.Version < r.After.Version || vm.IP != r.Grant.IPv4 || vm.ReservedIP != r.Grant.IPv4 || vm.NodeID != r.Grant.NodeID || vm.LibvirtUUID != r.Grant.UUID || vm.Mac != r.Grant.MAC || vm.LibvirtName != r.After.LibvirtName || vm.Name != r.After.Name || vm.NetworkName != r.After.NetworkName || !vm.DataProtected {
		return sgError(domain.CodeOwnership, "static IP reservation owner/address cannot be changed or released")
	}
	return nil
}

func (s *Store) ipReservationReplayLocked(r securitygroup.IPReservationRequest) (domain.Operation, bool, error) {
	op, err := s.getOperationByClientTokenLocked(r.Token)
	if err != nil {
		var p *policy.Error
		if errors.As(err, &p) && p.Code == domain.CodeNotFound {
			return op, false, nil
		}
		return op, false, err
	}
	payload, _ := json.Marshal(r)
	if err = matchExistingOp(op, OpIPReservation, r.VMID, string(payload)); err != nil {
		return op, true, err
	}
	receipt, err := s.ipReservationLocked(r.VMID)
	if err == nil && (receipt == nil || op.Status != domain.OpSucceeded) {
		err = sgError(domain.CodeUnknownState, "IP reservation receipt unavailable; reconcile original token")
	}
	return op, true, err
}

// ReplayIPReservation reads an existing original intent only. A lost HTTP reply
// is recovered with that same token without another host observation or write.
func (s *Store) ReplayIPReservation(r securitygroup.IPReservationRequest) (domain.Operation, bool, error) {
	if err := r.Validate(); err != nil {
		return domain.Operation{}, false, sgError(domain.CodeUsage, err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ipReservationReplayLocked(r)
}

// ReserveIP atomically changes journal metadata and writes the receipt. There
// is no host effect to dispatch or retry. Commit uncertainty requires lookup of
// this original token. A pre-existing fence or blocked intent refuses admission.
func (s *Store) ReserveIP(r securitygroup.IPReservationRequest, g securitygroup.IPGrant, b securitygroup.Binding) (domain.Operation, bool, error) {
	var op domain.Operation
	if err := r.Validate(); err != nil {
		return op, false, sgError(domain.CodeUsage, err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, false, err
	}
	defer s.db.Exec(`ROLLBACK`)
	if prior, found, err := s.ipReservationReplayLocked(r); found || err != nil {
		return prior, found, err
	}
	hash, err := g.Validate()
	if err != nil {
		return op, false, sgError(domain.CodeUsage, err.Error())
	}
	vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, r.VMID))
	if err != nil {
		return op, false, err
	}
	if vm.Version != r.Version || b.Version != r.Version {
		return op, false, sgError(domain.CodeOCC, "IP reservation VM version differs")
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	// A cold reservation binds only the closed persistent NIC. It carries no
	// stale/future TAP authority; policy enrollment still needs a fresh live TAP.
	portStateOK := vm.State == domain.VmActive && b.IfIndex > 0 && b.Device != "" || vm.State == domain.VmStopped && b.IfIndex == 0 && b.Device == ""
	if g.VMID != r.VMID || b.VMID != r.VMID || g.UUID != vm.LibvirtUUID || b.UUID != g.UUID || g.NodeID != vm.NodeID || b.NodeID != g.NodeID || g.MAC != vm.Mac || b.MAC != g.MAC || b.Name != name || b.Network != g.Network || !portStateOK || !b.LinkDown || b.IPv4 != vm.IP || !vm.DataProtected || (vm.IP != "" && vm.IP != g.IPv4) || (vm.ReservedIP != "" && vm.ReservedIP != g.IPv4) {
		return op, false, sgError(domain.CodeOwnership, "IP reservation closed-port owner/state/network/address differs")
	}
	var occupied int
	if err = s.db.QueryRow(`SELECT count(*) FROM vms WHERE vm_id=? AND fencing_op_id IS NOT NULL`, r.VMID).Scan(&occupied); err != nil {
		return op, false, err
	}
	var blocked int
	if err = s.db.QueryRow(`SELECT count(*) FROM operations WHERE vm_id=? AND status IN ('pending','running','blocked')`, r.VMID).Scan(&blocked); err != nil {
		return op, false, err
	}
	if occupied != 0 || blocked != 0 {
		return op, false, sgError(domain.CodeConflict, "IP reservation has an active fence/intent")
	}
	existing, err := s.ipReservationLocked(r.VMID)
	if err != nil {
		return op, false, err
	}
	if existing != nil {
		return op, false, sgError(domain.CodeConflict, "static reservation already exists; use original client_token")
	}
	rows, err := s.db.Query(`SELECT vm_id,ip,reserved_ip,payload FROM vms WHERE vm_id<>?`, r.VMID)
	if err != nil {
		return op, false, err
	}
	for rows.Next() {
		var id, raw string
		var ip, rip sql.NullString
		if err = rows.Scan(&id, &ip, &rip, &raw); err != nil {
			break
		}
		var other domain.VmRecord
		if json.Unmarshal([]byte(raw), &other) != nil {
			err = sgError(domain.CodeUnknownState, "unreadable peer owner")
			break
		}
		if ip.String == g.IPv4 || rip.String == g.IPv4 || strings.EqualFold(other.Mac, g.MAC) || strings.EqualFold(other.LibvirtUUID, g.UUID) {
			err = sgError(domain.CodeOwnership, "IP/MAC/UUID belongs to another journal owner")
			break
		}
		// Retained inventories are opaque but remain owners. An exact address/MAC/
		// UUID string anywhere in that bounded JSON is a conservative refusal.
		for _, inventory := range other.RetainedImportInventories {
			var retained any
			if json.Unmarshal(inventory, &retained) != nil {
				err = sgError(domain.CodeUnknownState, "unreadable retained owner")
				break
			}
			if retainedIPIdentity(retained, g) {
				err = sgError(domain.CodeOwnership, "identity belongs to a retained inventory")
				break
			}
		}
		if err != nil {
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return op, false, err
	}
	after := vm
	after.IP = g.IPv4
	after.ReservedIP = g.IPv4
	after.Version++
	receipt := IPReservationReceipt{Request: r, Grant: g, AuthoritySHA256: hash, Port: b, Before: vm, After: after}
	now := float64(time.Now().UnixNano()) / 1e9
	payload, _ := json.Marshal(r)
	op = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: OpIPReservation, VmID: r.VMID, Status: domain.OpSucceeded, Stage: "ip_reserved", CreatedAt: now, UpdatedAt: now, ExpectedVmVersion: &r.Version, ClientToken: r.Token, Payload: string(payload)}
	if err = s.fenceSecurityGroupSchemaLocked(); err != nil {
		return op, false, err
	}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,client_token,payload) VALUES(?,?,?,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), r.VMID, string(op.Status), op.Stage, now, now, r.Version, r.Token, op.Payload); err != nil {
		return op, false, err
	}
	raw, _ := json.Marshal(receipt)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, op.OperationID, "ip_reservation", string(raw), now); err != nil {
		return op, false, err
	}
	// Change only authoritative address columns/version, preserving payload bytes,
	// DATA, generations and retention metadata exactly.
	if _, err = s.db.Exec(`UPDATE vms SET ip=?,reserved_ip=?,version=version+1 WHERE vm_id=?`, g.IPv4, g.IPv4, r.VMID); err != nil {
		return op, false, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, false, err
	}
	return op, false, nil
}

func retainedIPIdentity(v any, g securitygroup.IPGrant) bool {
	switch x := v.(type) {
	case string:
		return x == g.IPv4 || strings.EqualFold(x, g.MAC) || strings.EqualFold(x, g.UUID)
	case []any:
		for _, v := range x {
			if retainedIPIdentity(v, g) {
				return true
			}
		}
	case map[string]any:
		for _, v := range x {
			if retainedIPIdentity(v, g) {
				return true
			}
		}
	}
	return false
}

// IPReservationPowerInput validates a single consistent journal snapshot. It
// reads only; a lost/stale/foreign fence never grants another host dispatch.
func (s *Store) IPReservationPowerInput(vm domain.VmRecord, opID string) (*IPReservationReceipt, error) {
	return s.ipReservationPowerInput(vm, opID, false)
}
func (s *Store) IPReservationPowerResumeInput(vm domain.VmRecord, opID string) (*IPReservationReceipt, error) {
	return s.ipReservationPowerInput(vm, opID, true)
}
func (s *Store) ipReservationPowerInput(vm domain.VmRecord, opID string, resuming bool) (*IPReservationReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return nil, err
	}
	defer s.db.Exec(`ROLLBACK`)
	r, err := s.ipReservationLocked(vm.VmID)
	if err != nil || r == nil {
		return r, err
	}
	current, fence, err := s.backupVMAndFenceLocked(vm.VmID)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(current, vm) || fence != opID {
		return nil, sgError(domain.CodeOCC, "IPAM power snapshot/fence changed")
	}
	if err = s.checkIPReservationLocked(vm); err != nil {
		return nil, err
	}
	if opID != "" {
		op, err := s.getOperationLocked(opID)
		if err != nil {
			return nil, err
		}
		want := domain.OpRunning
		if resuming {
			want = domain.OpBlocked
		}
		if op.VmID != vm.VmID || op.Status != want || (op.OpType != domain.OpStart && op.OpType != domain.OpStop) || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version {
			return nil, sgError(domain.CodeConflict, "IPAM power original intent status differs")
		}
	}
	return r, nil
}

// Existing dedicated writers have not qualified this closed-port profile yet.
// Call under the admission transaction before claiming or authorizing effects.
func (s *Store) requireNoIPReservationLocked(vmID string) error {
	r, err := s.ipReservationLocked(vmID)
	if err != nil {
		return err
	}
	if r != nil {
		return sgError(domain.CodePolicyDeny, "static IPAM owner requires qualified closed-port lifecycle")
	}
	return nil
}

// IPReservation reads the immutable grant receipt; absence is not authority.
func (s *Store) IPReservation(vmID string) (*IPReservationReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ipReservationLocked(vmID)
}
