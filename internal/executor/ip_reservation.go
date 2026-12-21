package executor

import (
	"context"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

type IPReservationPortReader interface {
	IPReservationPort(context.Context, domain.VmRecord) (securitygroup.Binding, error)
}

// ReserveIP requires deny-host=true and an exact server-controlled static
// assignment. It grants no guest configuration, network connection or power.
// The private daemon profile grants only reservation/closed-port policy.
// External address authority and physical lifecycle need qualification before activation.
func (e *Executor) ReserveIP(ctx context.Context, r securitygroup.IPReservationRequest) (domain.Operation, error) {
	var op domain.Operation
	if e == nil || e.Store == nil || !e.DenyHostMutate {
		return op, denyHostMutateErr()
	}
	if err := ctx.Err(); err != nil {
		return op, err
	}
	prior, found, err := e.Store.ReplayIPReservation(r)
	if found || err != nil {
		return prior, err
	}
	if e.IPReservationPorts == nil || securitygroup.ValidateIPGrants(e.StaticIPGrants) != nil {
		return op, ipReservationError(domain.CodePolicyDeny, "explicit static IP grants and closed-port reader required")
	}
	var grant *securitygroup.IPGrant
	for i := range e.StaticIPGrants {
		if e.StaticIPGrants[i].VMID == r.VMID {
			grant = &e.StaticIPGrants[i]
			break
		}
	}
	if grant == nil {
		return op, ipReservationError(domain.CodePolicyDeny, "VM has no static IP grant")
	}
	vm, err := e.Store.GetVM(r.VMID)
	if err != nil {
		return op, err
	}
	if vm.Version != r.Version {
		return op, ipReservationError(domain.CodeOCC, "IP reservation VM version differs")
	}
	b, err := e.IPReservationPorts.IPReservationPort(ctx, vm)
	if err != nil {
		return op, err
	}
	if err = ctx.Err(); err != nil {
		return op, err
	}
	op, _, err = e.Store.ReserveIP(r, *grant, b)
	return op, err
}

func ipReservationError(code domain.Code, text string) error {
	return &policy.Error{Code: code, Message: text}
}

// IPReservationPowerGuard proves a closed persistent NIC and (when running) a
// closed current live TAP on the exact configured host. It grants no power.
type IPReservationPowerGuard interface {
	CheckIPReservationPort(context.Context, domain.VmRecord, securitygroup.IPGrant, string) error
}

func (e *Executor) checkIPReservationPower(vm domain.VmRecord, opID, hostUUID string) error {
	return e.checkIPReservationPowerState(vm, opID, hostUUID, false)
}
func (e *Executor) checkIPReservationPowerResume(vm domain.VmRecord, opID, hostUUID string) error {
	return e.checkIPReservationPowerState(vm, opID, hostUUID, true)
}
func (e *Executor) checkIPReservationPowerState(vm domain.VmRecord, opID, hostUUID string, resuming bool) error {
	read := e.Store.IPReservationPowerInput
	if resuming {
		read = e.Store.IPReservationPowerResumeInput
	}
	r, err := read(vm, opID)
	if err != nil || r == nil {
		return err
	}
	guard, ok := e.IPReservationPorts.(IPReservationPowerGuard)
	if !ok {
		return ipReservationError(domain.CodePolicyDeny, "closed-port IPAM power guard required")
	}
	if hostUUID == "" {
		return ipReservationError(domain.CodeOwnership, "IPAM power requires a physical backend binding")
	}
	if err := guard.CheckIPReservationPort(context.Background(), vm, r.Grant, hostUUID); err != nil {
		return ipReservationError(domain.CodeUnknownState, "IPAM closed-port power authority unavailable")
	}
	return nil
}

// A configured SG assignment cannot bootstrap by powering an unreserved port.
// Reserve on the closed stopped NIC first. Stop remains available as containment.
// Once admitted, the durable receipt protects every existing power phase, even
// if in-memory grants are later removed; no new power authority is created here.
func (e *Executor) requireIPReservationBeforeStart(vm domain.VmRecord) error {
	if e.SecurityGroupScope == nil {
		return nil
	}
	p := e.SecurityGroupScope
	var grant *securitygroup.IPGrant
	for i := range p.Grants {
		if p.Grants[i].VMID == vm.VmID {
			grant = &p.Grants[i]
			break
		}
	}
	if grant == nil {
		return nil
	}
	if _, err := p.Digest(); err != nil || !e.DenyHostMutate || e.ImportSource == nil || e.ImportSource.NodeID != p.NodeID || p.Journal != e.Store.Path() {
		return denyHostMutateErr()
	}
	receipt, err := e.Store.IPReservation(vm.VmID)
	if err != nil {
		return err
	}
	if receipt == nil {
		return ipReservationError(domain.CodePolicyDeny, "SG-assigned VM needs a committed closed-port IP reservation before start")
	}
	if receipt.Grant != *grant {
		return ipReservationError(domain.CodeOwnership, "SG power assignment differs from committed receipt")
	}
	return nil
}
