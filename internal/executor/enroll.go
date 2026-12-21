package executor

import (
	"encoding/json"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

const (
	DemoName        = "demo"
	DemoLibvirtUUID = "00000000-0000-4000-8000-000000000001"
	ReservedALibvirtUUID = "00000000-0000-4000-8000-000000000002"
	ReservedCLibvirtUUID    = "00000000-0000-4000-8000-000000000003"
	ReservedBLibvirtUUID = "00000000-0000-4000-8000-000000000004"
)

var neighborLibvirtUUID = map[string]string{
	ReservedALibvirtUUID: "reserved-a",
	ReservedCLibvirtUUID:    "reserved-c",
	ReservedBLibvirtUUID: "reserved-b",
}

var forbiddenEnrollNames = map[string]struct{}{
	"reserved-a": {},
	"reserved-c":       {},
	"reserved-b":   {},
}

// UUIDFinder is a read-only host lookup used by EnrollExisting.
// Fake and Adapter implement it. Lookup must not Start/Stop/Undefine.
type UUIDFinder interface {
	FindByUUID(uuid string) (host.Snapshot, error)
}

func enrollNameAllowed(phys, name string) bool {
	if name == "" {
		return false
	}
	if _, bad := forbiddenEnrollNames[name]; bad {
		return false
	}
	if phys == DemoLibvirtUUID {
		return name == DemoName
	}
	return true
}

func (e *Executor) enrollUUIDAllowed(phys string) bool {
	if e == nil {
		return false
	}
	if e.AllowEnrollUUID != nil {
		if _, ok := e.AllowEnrollUUID[phys]; ok {
			return true
		}
	}
	// Back-compat: --allow-host-mutate-uuid also admitted enroll (and start/stop).
	if e.AllowHostMutateUUID != nil {
		if _, ok := e.AllowHostMutateUUID[phys]; ok {
			return true
		}
	}
	return false
}

func enrollIntentPayload(phys, name string) (string, error) {
	b, err := json.Marshal(map[string]any{
		"admit":        "existing",
		"libvirt_uuid": phys,
		"name":         name,
	})
	return string(b), err
}

func enrollAlreadyConflict(vm domain.VmRecord) *policy.Error {
	return &policy.Error{
		Code:    domain.CodeConflict,
		Message: "vm already enrolled; client_token does not match prior enroll",
		Details: map[string]any{"vm_id": vm.VmID, "name": vm.Name, "libvirt_uuid": vm.LibvirtUUID},
	}
}

// EnrollExisting admits an already-defined domain whose physical UUID is on
// AllowEnrollUUID and/or AllowHostMutateUUID. Journal-only: no define, no disk
// write, no XML mutate. Prefer AllowEnrollUUID so start/stop stay denied.
// client_token: when non-empty, token replay/validation runs even if the VM is
// already enrolled (identical token+request → prior operation_id; foreign or
// mismatched token → conflict). Empty token keeps legacy GetVM short-circuit
// (synthetic succeeded op with empty OperationID).
func (e *Executor) EnrollExisting(libvirtUUID, clientToken string) (domain.Operation, domain.VmRecord, error) {
	if e == nil || !e.DenyHostMutate {
		return domain.Operation{}, domain.VmRecord{}, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "enroll-existing requires --deny-host-mutate",
		}
	}
	phys, err := ParseAllowHostMutateUUID(libvirtUUID)
	if err != nil {
		return domain.Operation{}, domain.VmRecord{}, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "libvirt_uuid must be a UUID",
		}
	}
	if e.enrollmentForbidden(phys) {
		return domain.Operation{}, domain.VmRecord{}, denyHostMutateErr()
	}
	if !e.enrollUUIDAllowed(phys) {
		return domain.Operation{}, domain.VmRecord{}, denyHostMutateErr()
	}

	existing, gerr := e.Store.GetVM(phys)
	var enrolled *domain.VmRecord
	if gerr == nil {
		if existing.LibvirtUUID != phys || !e.enrollmentNameAllowed(phys, existing.Name) {
			return domain.Operation{}, existing, &policy.Error{
				Code:    domain.CodeConflict,
				Message: "vm_id already enrolled with different identity",
				Details: map[string]any{"vm_id": existing.VmID, "name": existing.Name, "libvirt_uuid": existing.LibvirtUUID},
			}
		}
		enrolled = &existing
	} else {
		var pe *policy.Error
		if !errors.As(gerr, &pe) || pe.Code != domain.CodeNotFound {
			return domain.Operation{}, domain.VmRecord{}, gerr
		}
	}

	if clientToken != "" {
		return e.enrollWithClientToken(phys, clientToken, enrolled)
	}
	// Legacy no-token: already enrolled → synthetic success (empty OperationID).
	if enrolled != nil {
		return domain.Operation{OpType: domain.OpEnroll, VmID: phys, Status: domain.OpSucceeded, Stage: "done"}, *enrolled, nil
	}
	return e.enrollAdmitNew(phys, "")
}

func (e *Executor) enrollWithClientToken(phys, clientToken string, enrolled *domain.VmRecord) (domain.Operation, domain.VmRecord, error) {
	var name string
	if enrolled != nil {
		name = enrolled.Name
	} else {
		snap, err := e.enrollLookupSnap(phys)
		if err != nil {
			return domain.Operation{}, domain.VmRecord{}, err
		}
		if err := e.enrollAssertNameFree(phys, snap.Name); err != nil {
			return domain.Operation{}, domain.VmRecord{}, err
		}
		name = snap.Name
	}
	payload, err := enrollIntentPayload(phys, name)
	if err != nil {
		return domain.Operation{}, domain.VmRecord{}, err
	}

	if enrolled != nil {
		prior, err := e.Store.GetOperationByClientToken(clientToken)
		if err != nil {
			var pe *policy.Error
			if errors.As(err, &pe) && pe.Code == domain.CodeNotFound {
				return domain.Operation{}, *enrolled, enrollAlreadyConflict(*enrolled)
			}
			return domain.Operation{}, *enrolled, err
		}
		if merr := store.MatchExistingClientToken(prior, domain.OpEnroll, phys, payload); merr != nil {
			return prior, *enrolled, merr
		}
		if prior.Status == domain.OpSucceeded && prior.VmID == phys {
			return prior, *enrolled, nil
		}
		return prior, domain.VmRecord{}, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "idempotent enroll still in flight; retry later",
			Details: map[string]any{"operation_id": prior.OperationID, "status": string(prior.Status)},
		}
	}

	return e.enrollAdmitNew(phys, clientToken)
}

func (e *Executor) enrollLookupSnap(phys string) (host.Snapshot, error) {
	finder, ok := e.Host.(UUIDFinder)
	if !ok || e.Host == nil {
		return host.Snapshot{}, &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "host lookup required for enroll-existing",
		}
	}
	snap, err := finder.FindByUUID(phys)
	if err != nil {
		return host.Snapshot{}, err
	}
	if snap.UUID != phys || !e.enrollmentNameAllowed(phys, snap.Name) {
		return host.Snapshot{}, denyHostMutateErr()
	}
	return snap, nil
}

func (e *Executor) enrollAssertNameFree(phys, name string) error {
	vms, err := e.Store.ListVMs()
	if err != nil {
		return err
	}
	for _, vm := range vms {
		if vm.Name == name && vm.VmID != phys {
			return &policy.Error{
				Code:    domain.CodeConflict,
				Message: "name already enrolled",
				Details: map[string]any{"vm_id": vm.VmID, "name": name},
			}
		}
	}
	return nil
}

func (e *Executor) enrollAdmitNew(phys, clientToken string) (domain.Operation, domain.VmRecord, error) {
	snap, err := e.enrollLookupSnap(phys)
	if err != nil {
		return domain.Operation{}, domain.VmRecord{}, err
	}
	if err := e.enrollAssertNameFree(phys, snap.Name); err != nil {
		return domain.Operation{}, domain.VmRecord{}, err
	}

	state := domain.VmStopped
	if snap.State == "running" {
		state = domain.VmActive
	}
	payload, err := enrollIntentPayload(phys, snap.Name)
	if err != nil {
		return domain.Operation{}, domain.VmRecord{}, err
	}
	op, reused, err := e.Store.CreateOperation(domain.OpEnroll, phys, "enroll", clientToken, payload, nil)
	if err != nil {
		return op, domain.VmRecord{}, err
	}
	if reused {
		if op.Status == domain.OpSucceeded && op.VmID == phys {
			vm, gerr := e.Store.GetVM(phys)
			return op, vm, gerr
		}
		return op, domain.VmRecord{}, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "idempotent enroll still in flight; retry later",
			Details: map[string]any{"operation_id": op.OperationID, "status": string(op.Status)},
		}
	}

	// Another enroll may have finished between CreateOperation and PutVM.
	if again, gerr := e.Store.GetVM(phys); gerr == nil {
		op, _ = e.failOp(op.OperationID, enrollAlreadyConflict(again))
		return op, again, enrollAlreadyConflict(again)
	} else {
		var pe *policy.Error
		if !errors.As(gerr, &pe) || pe.Code != domain.CodeNotFound {
			op, _ = e.failOp(op.OperationID, gerr)
			return op, domain.VmRecord{}, gerr
		}
	}

	vm := domain.VmRecord{
		VmID:          phys,
		Name:          snap.Name,
		State:         state,
		Version:       1,
		DataProtected: true,
		LibvirtName:   snap.Name,
		LibvirtUUID:   phys,
		// Volumes stay empty: enroll must not invent disk paths or mutate XML.
	}
	if err := e.Store.PutVM(vm); err != nil {
		op, _ = e.failOp(op.OperationID, err)
		return op, vm, err
	}
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpSucceeded, "done", "", "", phys)
	if err != nil {
		return op, vm, err
	}
	return op, vm, nil
}
