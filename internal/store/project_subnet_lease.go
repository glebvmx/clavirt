package store

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/vpc"
)

const projectSubnetLeaseEvent = "project_subnet_lease"

// ProjectSubnetLease belongs to the original VM create operation. The durable
// request remains the client's original intent while the receipt holds the
// server-selected attachment.
type ProjectSubnetLease struct {
	SubnetID    string `json:"subnet_id"`
	VMName      string `json:"vm_name"`
	IPv4        string `json:"ipv4"`
	MAC         string `json:"mac"`
	NetworkName string `json:"network_name"`
	Gateway     string `json:"gateway"`
	PrefixBits  int    `json:"prefix_bits"`
}

func (s *Store) reserveProjectSubnetLocked(subnetID, name, token string) (ProjectSubnetLease, error) {
	var result ProjectSubnetLease
	var busy int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=? AND status IN ('pending','running','blocked')`, OpProjectNetwork).Scan(&busy); err != nil {
		return result, err
	}
	if busy != 0 {
		return result, sgError(domain.CodeConflict, "reconcile the project network intent before reserving a port")
	}
	networks, err := s.projectNetworksLocked()
	if err != nil {
		return result, err
	}
	subnet, found := networks[subnetID]
	if !found || subnet.VPCID == "" {
		return result, sgError(domain.CodeNotFound, "project subnet not found")
	}
	prefix, err := netip.ParsePrefix(subnet.CIDR)
	if err != nil {
		return result, sgError(domain.CodeUnknownState, "invalid project subnet range in journal")
	}
	ips := map[netip.Addr]struct{}{}
	macs := make(map[string]struct{}, len(s.project.LANAddresses))
	for _, mac := range s.project.LANAddresses {
		macs[mac] = struct{}{}
	}
	if err := s.projectSubnetOccupancyLocked(ips, macs); err != nil {
		return result, err
	}
	ip, err := vpc.NextAddress(prefix, ips)
	if err != nil {
		return result, sgError(domain.CodeConflict, err.Error())
	}
	// Locally administered unicast Ethernet address, stable across replays.
	sum := sha256.Sum256([]byte("clavirt-vpc-port\x00" + token))
	address := net.HardwareAddr{0x02, sum[0], sum[1], sum[2], sum[3], sum[4]}.String()
	if _, used := macs[address]; used {
		return result, sgError(domain.CodeConflict, "generated MAC is already reserved")
	}
	return ProjectSubnetLease{SubnetID: subnet.ID, VMName: name, IPv4: ip.String(),
		MAC: address, NetworkName: subnet.ID, Gateway: prefix.Addr().Next().String(), PrefixBits: prefix.Bits()}, nil
}

func (s *Store) projectSubnetOccupancyLocked(ips map[netip.Addr]struct{}, macs map[string]struct{}) error {
	rows, err := s.db.Query(`
SELECT o.operation_id,json_extract(o.payload,'$.subnet_id'),json_extract(o.payload,'$.name'),coalesce(a.payload,'')
FROM operations o LEFT JOIN operation_audit a ON a.operation_id=o.operation_id AND a.event=?
WHERE o.op_type='create' AND coalesce(json_extract(o.payload,'$.subnet_id'),'')<>''
AND NOT(o.status='failed' AND o.stage='project_create_rejected_before_host' AND o.vm_id IS NULL)`, projectSubnetLeaseEvent)
	if err != nil {
		return err
	}
	seen := map[string]struct{}{}
	for rows.Next() {
		var operationID, subnetID, name, raw string
		if err := rows.Scan(&operationID, &subnetID, &name, &raw); err != nil {
			rows.Close()
			return err
		}
		var lease ProjectSubnetLease
		_, duplicate := seen[operationID]
		if duplicate || json.Unmarshal([]byte(raw), &lease) != nil || !validProjectSubnetLease(lease, subnetID, name) {
			rows.Close()
			return sgError(domain.CodeUnknownState, "project subnet lease history is incomplete")
		}
		seen[operationID] = struct{}{}
		ip := netip.MustParseAddr(lease.IPv4)
		if _, used := ips[ip]; used {
			rows.Close()
			return sgError(domain.CodeUnknownState, "duplicate project subnet IP reservation")
		}
		if _, used := macs[lease.MAC]; used {
			rows.Close()
			return sgError(domain.CodeUnknownState, "duplicate project subnet MAC reservation")
		}
		ips[ip], macs[lease.MAC] = struct{}{}, struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	rows, err = s.db.Query(`SELECT coalesce(ip,''),coalesce(reserved_ip,''),coalesce(json_extract(payload,'$.mac'),'') FROM vms`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ip, reserved, mac string
		if err := rows.Scan(&ip, &reserved, &mac); err != nil {
			return err
		}
		for _, text := range []string{ip, reserved} {
			if parsed, err := netip.ParseAddr(text); err == nil && parsed.Is4() {
				ips[parsed] = struct{}{}
			}
		}
		if parsed, err := net.ParseMAC(mac); err == nil {
			macs[parsed.String()] = struct{}{}
		}
	}
	return rows.Err()
}

func validProjectSubnetLease(lease ProjectSubnetLease, subnetID, name string) bool {
	ip, errIP := netip.ParseAddr(lease.IPv4)
	gateway, errGateway := netip.ParseAddr(lease.Gateway)
	mac, errMAC := net.ParseMAC(lease.MAC)
	prefix := netip.PrefixFrom(ip, lease.PrefixBits).Masked()
	return subnetID != "" && lease.SubnetID == subnetID && lease.VMName == name && lease.NetworkName == subnetID &&
		errIP == nil && ip.Is4() && ip.IsPrivate() && errGateway == nil && gateway.Is4() && gateway != ip &&
		lease.PrefixBits >= 8 && lease.PrefixBits <= 30 && prefix.Addr().Next() == gateway && prefix.Contains(ip.Next()) &&
		errMAC == nil && len(mac) == 6 && mac[0] == 0x02 && mac.String() == lease.MAC
}

func (s *Store) ProjectSubnetLease(operationID string) (ProjectSubnetLease, error) {
	if s.project == nil {
		return ProjectSubnetLease{}, sgError(domain.CodePolicyDeny, "project subnet journal required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.projectSubnetLeaseLocked(operationID)
}

func (s *Store) projectSubnetLeaseLocked(operationID string) (ProjectSubnetLease, error) {
	var lease ProjectSubnetLease
	var subnetID, name, raw string
	var count int
	err := s.db.QueryRow(`SELECT count(*),coalesce(min(json_extract(o.payload,'$.subnet_id')),''),
coalesce(min(json_extract(o.payload,'$.name')),''),coalesce(min(a.payload),'')
FROM operations o JOIN operation_audit a ON a.operation_id=o.operation_id AND a.event=?
WHERE o.operation_id=? AND o.op_type='create'`, projectSubnetLeaseEvent, operationID).Scan(&count, &subnetID, &name, &raw)
	if err != nil {
		return lease, err
	}
	if count != 1 || json.Unmarshal([]byte(raw), &lease) != nil || !validProjectSubnetLease(lease, subnetID, name) {
		return lease, sgError(domain.CodeUnknownState, fmt.Sprintf("project subnet lease unavailable for %s", operationID))
	}
	return lease, nil
}

// CompleteProjectSubnetCreate publishes the VM and terminal create receipt in
// the same transaction, after the executor verifies the closed native port.
func (s *Store) CompleteProjectSubnetCreate(operationID string, vm domain.VmRecord) (domain.Operation, error) {
	var op domain.Operation
	if s.project == nil || vm.SubnetID == "" || vm.State != domain.VmStopped || vm.LibvirtUUID == "" || vm.VmID == "" || vm.Version != 1 {
		return op, sgError(domain.CodePolicyDeny, "stopped project VM required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(operationID)
	if err != nil {
		return op, err
	}
	definition, written, err := s.projectSubnetDefinitionLocked(operationID)
	if err != nil {
		return op, err
	}
	ready := op.Status == domain.OpRunning && op.Stage == "persist"
	if written {
		ready = ready || op.Status == domain.OpRunning && (op.Stage == "host_provision" || op.Stage == "host_confirm_stopped") ||
			op.Status == domain.OpBlocked && (op.Stage == "reconcile_unknown" || op.Stage == "ambiguous_host_outcome")
		record := vm
		record.Volumes = nil
		if !reflect.DeepEqual(record, definition.VM) {
			return op, sgError(domain.CodeOwnership, "VM differs from the journaled subnet definition")
		}
	}
	if op.OpType != domain.OpCreate || !ready || op.VmID != "" {
		return op, sgError(domain.CodeOCC, "original project VM create is not ready to commit")
	}
	lease, err := s.projectSubnetLeaseLocked(operationID)
	if err != nil {
		return op, err
	}
	if !lease.matchesVM(vm) {
		return op, sgError(domain.CodeOwnership, "VM does not match its original project subnet lease")
	}
	var owners int
	if err := s.db.QueryRow(`SELECT count(*) FROM vms WHERE vm_id=? OR json_extract(payload,'$.libvirt_uuid')=?`, vm.VmID, vm.LibvirtUUID).Scan(&owners); err != nil {
		return op, err
	}
	if owners != 0 {
		return op, sgError(domain.CodeOwnership, "original subnet domain already has a journal owner")
	}
	if err := s.reserveAndPutVMTx(vm); err != nil {
		return op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err := s.db.Exec(`UPDATE operations SET vm_id=?,status='succeeded',stage='done',error_code=NULL,error_message=NULL,updated_at=? WHERE operation_id=?`, vm.VmID, now, operationID); err != nil {
		return op, err
	}
	if err := s.sgCommitLocked(); err != nil {
		return op, err
	}
	op.VmID, op.Status, op.Stage, op.UpdatedAt = vm.VmID, domain.OpSucceeded, "done", now
	op.ErrorCode, op.ErrorMessage = "", ""
	return op, nil
}

func (l ProjectSubnetLease) matchesVM(vm domain.VmRecord) bool {
	return validProjectSubnetLease(l, vm.SubnetID, vm.Name) && vm.IP == l.IPv4 && vm.Mac == l.MAC && vm.NetworkName == l.NetworkName && vm.Gateway == l.Gateway
}

// ProjectVMSubnetLease checks the exact successful create receipt for a VM.
// A journal VM record alone does not authorize an address or TAP.
func (s *Store) ProjectVMSubnetLease(vm domain.VmRecord) (ProjectSubnetLease, error) {
	if s.project == nil {
		return ProjectSubnetLease{}, sgError(domain.CodePolicyDeny, "project subnet journal required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.projectVMSubnetLeaseLocked(vm)
}

func (s *Store) projectVMSubnetLeaseLocked(vm domain.VmRecord) (ProjectSubnetLease, error) {
	var lease ProjectSubnetLease
	var raw string
	var count int
	err := s.db.QueryRow(`SELECT count(*),coalesce(min(a.payload),'')
FROM operations o JOIN operation_audit a ON a.operation_id=o.operation_id AND a.event=?
WHERE o.vm_id=? AND o.op_type='create' AND o.status='succeeded'
AND json_extract(o.payload,'$.subnet_id')=? AND json_extract(o.payload,'$.name')=?`, projectSubnetLeaseEvent, vm.VmID, vm.SubnetID, vm.Name).Scan(&count, &raw)
	if err != nil {
		return lease, err
	}
	if count != 1 || json.Unmarshal([]byte(raw), &lease) != nil || !lease.matchesVM(vm) {
		return ProjectSubnetLease{}, sgError(domain.CodeOwnership, "VM does not match its original project subnet lease")
	}
	return lease, nil
}

func (s *Store) checkVPCGroupMembersLocked(vpcID string, config *vpc.GroupConfig, networks map[string]ProjectNetwork) error {
	for _, member := range config.Members {
		vm, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, member.VMID))
		if err != nil {
			return err
		}
		subnet, found := networks[vm.SubnetID]
		if !found || subnet.VPCID != vpcID || (vm.State != domain.VmStopped && vm.State != domain.VmActive) {
			return sgError(domain.CodeOwnership, "group member is outside the project VPC or unavailable")
		}
		if _, err := s.projectVMSubnetLeaseLocked(vm); err != nil {
			return err
		}
	}
	return nil
}
