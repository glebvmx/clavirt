package executor

import (
	"context"
	"encoding/json"
	"math"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) ProjectDiskGrowConfigured() bool {
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || p == nil || e.Store == nil || !e.Store.ProjectScoped() || e.DenyHostMutate || e.LockNativeGC == nil {
		return false
	}
	_, ok = p.Ops.(provisioner.SystemDiskOps)
	return ok
}

func (e *Executor) LookupGrowDiskIntent(vmID string, version, sizeGB int, token, dataVolumeID string) (domain.Operation, error) {
	op, err := e.Store.GetOperationByClientToken(token)
	if err != nil {
		return domain.Operation{}, err
	}
	var intent store.GrowDiskIntent
	if op.OpType != domain.OpGrowDisk || op.VmID != vmID || op.ExpectedVmVersion == nil ||
		*op.ExpectedVmVersion != version || json.Unmarshal([]byte(op.Payload), &intent) != nil || intent.SizeGB != sizeGB || intent.DataVolumeID() != dataVolumeID {
		return domain.Operation{}, &policy.Error{Code: domain.CodeConflict, Message: "original disk grow intent differs"}
	}
	return op, nil
}

// ExecuteGrowDisk holds the existing native disk writer lock until independent
// host readback and journal commit. Observation of a lost response never dispatches.
func (e *Executor) ExecuteGrowDisk(ctx context.Context, vmID string, version, sizeGB int, token, reconcile, dataVolumeID string) (domain.Operation, error) {
	var op domain.Operation
	if !e.ProjectDiskGrowConfigured() {
		return op, &policy.Error{Code: domain.CodePolicyDeny, Message: "native project disk grow unavailable"}
	}
	if vmID == "" || version < 1 || sizeGB < 1 || uint64(sizeGB) > math.MaxInt64>>30 || token == "" ||
		(reconcile != "" && reconcile != "observe") {
		return op, &policy.Error{Code: domain.CodeUsage, Message: "invalid disk grow request"}
	}
	unlock, err := e.LockNativeGC()
	if err != nil {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "native disk writer busy", Details: map[string]any{"reason": err.Error()}}
	}
	defer unlock()
	op, err = e.LookupGrowDiskIntent(vmID, version, sizeGB, token, dataVolumeID)
	exists := err == nil
	if err != nil && (!isNotFound(err) || reconcile != "") {
		return op, err
	}
	if exists && (op.Status == domain.OpSucceeded || op.Status == domain.OpResolved) {
		return op, nil
	}
	if exists && reconcile == "" {
		return idempotentReplay(op, "disk grow")
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return op, err
	}
	if vm.Version != version {
		return op, &policy.Error{Code: domain.CodeOCC, Message: "disk grow VM version differs"}
	}
	p := e.Provisioner.(*provisioner.LibvirtDisposable)
	native := p.Ops.(provisioner.SystemDiskOps)
	currentGB := vm.DiskGB
	expectedVolumeID := vm.ActiveGenerationID + "-os"
	var disk provisioner.SystemDisk
	if dataVolumeID == "" {
		disk, err = p.SystemDiskBinding(vm)
	} else {
		expectedVolumeID = dataVolumeID
		currentGB, err = e.Store.ProjectDataDiskGB(vmID)
		if err != nil {
			return op, err
		}
		disk, err = p.DataDiskBinding(vm, dataVolumeID)
	}
	if err != nil {
		return op, err
	}
	if currentGB <= 0 || sizeGB <= currentGB {
		return op, &policy.Error{Code: domain.CodeUsage, Message: "disk target must exceed current size"}
	}
	if err := ctx.Err(); err != nil {
		return op, err
	}
	before, target := uint64(currentGB)<<30, uint64(sizeGB)<<30
	if !exists {
		capacity, err := native.SystemDiskCapacity(disk)
		if err != nil {
			return op, err
		}
		if capacity != before {
			return op, &policy.Error{Code: domain.CodeConflict, Message: "disk capacity differs from the journal"}
		}
		if err := provisioner.CheckDiskGrowSpace(disk.Path, target-before); err != nil {
			return op, err
		}
		var reused bool
		op, reused, err = e.Store.BeginGrowDisk(vmID, version, sizeGB, token, dataVolumeID)
		if err != nil {
			return op, err
		}
		if reused {
			return idempotentReplay(op, "disk grow")
		}
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)

	var intent store.GrowDiskIntent
	if json.Unmarshal([]byte(op.Payload), &intent) != nil || intent.LibvirtUUID != vm.LibvirtUUID || intent.FromGB != currentGB ||
		intent.SizeGB != sizeGB || intent.Path != disk.Path || intent.GenerationID != vm.ActiveGenerationID || intent.VolumeID != expectedVolumeID || intent.Data != disk.Data {
		return op, &policy.Error{Code: domain.CodeOwnership, Message: "journal disk binding differs"}
	}
	fence, err := e.Store.FencingOpID(vmID)
	if err != nil {
		return op, err
	}
	if fence != op.OperationID || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "disk grow requires original VM fence"}
	}
	if !exists {
		if e.FaultHold != nil {
			e.FaultHold("before_host_provision")
		}
		if err := e.Store.MarkGrowDiskDispatch(op.OperationID); err != nil {
			return op, err
		}
		op.Stage = store.GrowDiskDispatched
		if err := native.GrowSystemDisk(disk, before, target); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		if e.FaultHold != nil {
			e.FaultHold("after_host_effect")
		}
	}
	capacity, err := native.SystemDiskCapacity(disk)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	undispatched := op.Stage == store.GrowDiskPrepared
	if (undispatched && capacity != before) || (!undispatched && capacity != target) {
		return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{Code: domain.CodeUnknownState, Message: "disk observation differs from the journal stage", Details: map[string]any{"observed_bytes": capacity, "source_bytes": before, "target_bytes": target}})
	}
	if e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	done, err := e.Store.CompleteGrowDisk(op.OperationID, undispatched)
	if err != nil {
		// A commit with a lost acknowledgement must never demote a successful operation.
		actual, readErr := e.Store.GetOperation(op.OperationID)
		if readErr == nil && (actual.Status == domain.OpSucceeded || actual.Status == domain.OpResolved) {
			return actual, nil
		}
		return op, err
	}
	return done, nil
}
