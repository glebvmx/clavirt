package executor

import (
	"context"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) createProjectSubnetVM(ctx context.Context, op domain.Operation, spec CreateSpec, lease store.ProjectSubnetLease, diskGB int, backend ProjectSubnetVMBackend) (domain.Operation, domain.VmRecord, error) {
	if !spec.StartStopped || spec.DataVolumePath != "" {
		return e.failCreate(op.OperationID, &policy.Error{Code: domain.CodePolicyDeny, Message: "subnet VM creation requires a stopped guest and project-owned storage"})
	}
	uuid, err := provisioner.NewDomainUUID()
	if err != nil {
		return e.failCreate(op.OperationID, err)
	}
	now := time.Now().UnixNano()
	generation := fmt.Sprintf("gen-%d", now)
	vm := domain.VmRecord{
		VmID: fmt.Sprintf("vm-%d", now), Name: spec.Name, State: domain.VmStopped, Version: 1,
		IP: lease.IPv4, Mac: lease.MAC, SubnetID: lease.SubnetID, NetworkName: lease.NetworkName, Gateway: lease.Gateway,
		DNSServers:  append([]string(nil), spec.DNSServers...),
		LibvirtUUID: uuid, DataProtected: spec.DataProtected, ActiveGenerationID: generation,
		DiskGB: diskGB, MemoryMB: spec.MemoryMB, VCPUs: spec.VCPUs,
		Generations: []domain.Generation{{GenerationID: generation, ImageDigest: spec.ImageDigest, ConfigHash: spec.ConfigHash, Active: true}},
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)
	op, err = e.Store.BeginProjectSubnetDefinition(op.OperationID, store.ProjectSubnetDefinition{VM: vm, DataDiskGB: spec.DataDiskGB})
	if err != nil {
		return op, domain.VmRecord{}, err
	}
	return e.defineProjectSubnetVM(ctx, op, vm, spec, lease, backend)
}

func (e *Executor) defineProjectSubnetVM(ctx context.Context, op domain.Operation, vm domain.VmRecord, spec CreateSpec, lease store.ProjectSubnetLease, backend ProjectSubnetVMBackend) (domain.Operation, domain.VmRecord, error) {
	if e.FaultHold != nil {
		e.FaultHold("before_host_provision")
	}
	result, err := e.Provisioner.Create(provisioner.Spec{
		Name: vm.Name, GuestHostname: e.Store.GuestHostname(vm.Name),
		IP: vm.IP, MAC: vm.Mac, NetworkName: vm.NetworkName, Gateway: vm.Gateway,
		ImageDigest: spec.ImageDigest, ConfigHash: spec.ConfigHash, GenerationID: vm.ActiveGenerationID, CreateUUID: vm.LibvirtUUID,
		DiskGB: vm.DiskGB, MemoryMB: vm.MemoryMB, VCPUs: vm.VCPUs, DataDiskGB: spec.DataDiskGB,
		SSHAuthorizedKeys: append([]string(nil), spec.SSHAuthorizedKeys...), DNSServers: append([]string(nil), spec.DNSServers...),
		StartStopped: true, NetworkLinkDown: true, IPv4PrefixBits: lease.PrefixBits,
	})
	if got, _ := result.Details["uuid"].(string); err != nil || !result.OK || got != vm.LibvirtUUID {
		blocked, blockErr := e.ambiguousOutcome(op.OperationID, "", &policy.Error{Code: domain.CodeUnknownState, Message: "verify the original subnet domain before another effect"})
		return blocked, domain.VmRecord{}, blockErr
	}
	if fake, ok := e.Host.(*host.Fake); ok {
		fake.Domains[vm.Name] = host.Snapshot{Name: vm.Name, State: "shutoff", UUID: vm.LibvirtUUID}
	}
	if e.FaultHold != nil {
		e.FaultHold("after_host_effect")
	}
	if err := backend.ConfirmClosedProjectPort(ctx, lease, vm.LibvirtUUID); err != nil {
		blocked, blockErr := e.ambiguousOutcome(op.OperationID, "", err)
		return blocked, domain.VmRecord{}, blockErr
	}
	if e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	return e.completeProjectSubnetVM(op, vm, spec, result.Details)
}

func (e *Executor) redispatchAbsentManagedMember(ctx context.Context, parentID, childID string, spec CreateSpec) (domain.VmRecord, error) {
	var vm domain.VmRecord
	backend, ok := e.ProjectNetwork.(interface {
		ProjectSubnetVMBackend
		ConfirmAbsentProjectPort(context.Context, store.ProjectSubnetLease, string) error
	})
	storage, storageOK := e.Provisioner.(interface{ ConfirmSubnetStorageAbsent(domain.VmRecord) error })
	unknown := &policy.Error{Code: domain.CodeUnknownState, Message: "original managed PostgreSQL VM preimage is unconfirmed"}
	if !ok || !storageOK || !e.ProjectSubnetVMConfigured() {
		return vm, unknown
	}
	unlock, err := backend.LockProjectNetwork(ctx)
	if err != nil {
		return vm, err
	}
	defer unlock()
	child, err := e.Store.GetOperation(childID)
	if err != nil {
		return vm, err
	}
	payload, err := createIntentPayload(spec)
	if err != nil || child.Payload != payload || child.ClientToken != spec.ClientToken || child.Status != domain.OpBlocked ||
		(child.Stage != "ambiguous_host_outcome" && child.Stage != "reconcile_unknown") || e.isLive(childID) {
		return vm, unknown
	}
	definition, found, err := e.Store.ProjectSubnetDefinition(childID)
	if err != nil || !found || definition.VM.Name != spec.Name || definition.VM.SubnetID != spec.SubnetID ||
		!definition.VM.DataProtected || definition.DataDiskGB != spec.DataDiskGB {
		return vm, unknown
	}
	lease, err := e.Store.ProjectSubnetLease(childID)
	if err != nil {
		return vm, err
	}
	if err := backend.ConfirmAbsentProjectPort(ctx, lease, definition.VM.LibvirtUUID); err != nil {
		return vm, unknown
	}
	if err := storage.ConfirmSubnetStorageAbsent(definition.VM); err != nil {
		return vm, unknown
	}
	if e.Storage != nil {
		if err := e.Storage.AssertCanAllocate(definition.VM.DiskGB+definition.DataDiskGB, spec.Name); err != nil {
			return vm, err
		}
	}
	if err := ctx.Err(); err != nil {
		return vm, err
	}
	child, err = e.Store.RedispatchManagedPostgreSQLMember(parentID, childID, child.UpdatedAt)
	if err != nil {
		return vm, err
	}
	e.beginLive(childID)
	defer e.endLive(childID)
	_, vm, err = e.defineProjectSubnetVM(ctx, child, definition.VM, spec, lease, backend)
	return vm, err
}

func (e *Executor) completeProjectSubnetVM(original domain.Operation, vm domain.VmRecord, spec CreateSpec, details map[string]any) (domain.Operation, domain.VmRecord, error) {
	vm.Volumes = volumesFromProvision(vm.VmID, vm.ActiveGenerationID, spec, details)
	op, err := e.Store.CompleteProjectSubnetCreate(original.OperationID, vm)
	if err != nil {
		actual, readErr := e.Store.GetOperation(original.OperationID)
		if readErr == nil && actual.Status == domain.OpSucceeded && actual.VmID == vm.VmID {
			stored, readErr := e.Store.GetVM(vm.VmID)
			return actual, stored, readErr
		}
		return original, domain.VmRecord{}, &policy.Error{Code: domain.CodeUnknownState, Message: "original subnet VM creation requires journal readback"}
	}
	return op, vm, nil
}

// ResolveProjectSubnetCreate only publishes a known native postimage of the
// original dispatched operation. It never defines, starts or deletes a domain.
func (e *Executor) ResolveProjectSubnetCreate(ctx context.Context, id string) (domain.Operation, domain.VmRecord, error) {
	backend, _ := e.ProjectNetwork.(ProjectSubnetVMBackend)
	observer, supported := e.Provisioner.(interface {
		ObserveSubnetDefinition(domain.VmRecord, int) (provisioner.Result, error)
	})
	if !supported || !e.ProjectSubnetVMConfigured() {
		return domain.Operation{}, domain.VmRecord{}, &policy.Error{Code: domain.CodePolicyDeny, Message: "native subnet definition observer required"}
	}
	unlock, err := backend.LockProjectNetwork(ctx)
	if err != nil {
		return domain.Operation{}, domain.VmRecord{}, err
	}
	defer unlock()
	op, err := e.Store.GetOperation(id)
	if err != nil {
		return op, domain.VmRecord{}, err
	}
	definition, found, err := e.Store.ProjectSubnetDefinition(id)
	if err != nil {
		return op, domain.VmRecord{}, err
	}
	if !found || op.OpType != domain.OpCreate {
		return op, domain.VmRecord{}, &policy.Error{Code: domain.CodePolicyDeny, Message: "operation has no journaled subnet definition"}
	}
	vm := definition.VM
	if op.Status == domain.OpSucceeded && op.VmID == vm.VmID {
		stored, err := e.Store.GetVM(vm.VmID)
		return op, stored, err
	}
	if (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) || op.VmID != "" {
		return op, domain.VmRecord{}, &policy.Error{Code: domain.CodeConflict, Message: "original subnet definition is outside the expected reconciliation state"}
	}
	e.beginLive(id)
	defer e.endLive(id)
	lease, err := e.Store.ProjectSubnetLease(id)
	if err != nil {
		return op, domain.VmRecord{}, err
	}
	unknown := &policy.Error{Code: domain.CodeUnknownState, Message: "original stopped subnet domain and storage could not be proven"}
	if err := backend.ConfirmClosedProjectPort(ctx, lease, vm.LibvirtUUID); err != nil {
		return op, domain.VmRecord{}, unknown
	}
	result, err := observer.ObserveSubnetDefinition(vm, definition.DataDiskGB)
	if got, _ := result.Details["uuid"].(string); err != nil || !result.OK || got != vm.LibvirtUUID {
		return op, domain.VmRecord{}, unknown
	}
	if err := backend.ConfirmClosedProjectPort(ctx, lease, vm.LibvirtUUID); err != nil {
		return op, domain.VmRecord{}, unknown
	}
	return e.completeProjectSubnetVM(op, vm, CreateSpec{DataProtected: vm.DataProtected}, result.Details)
}
