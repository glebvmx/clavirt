package executor

import (
	"context"
	"encoding/json"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

type BackupPortRuntime struct {
	VMID, UUID, Name string
	Access           func(domain.VmRecord, *bool) (domain.BackupPortState, error)
}

func (e *Executor) ExecuteBackupPort(ctx context.Context, vmID string, version int, token string, present bool, mode string) (domain.Operation, error) {
	var op domain.Operation
	port := e.BackupPort
	if port == nil || port.Access == nil || e.LockNativeGC == nil || e.DenyHostMutate ||
		!e.Store.ProjectScoped() || vmID != port.VMID {
		return op, &policy.Error{Code: domain.CodePolicyDeny, Message: "project backup file port unavailable"}
	}
	if token == "" || (mode != "" && mode != "observe" && mode != "finish") {
		return op, &policy.Error{Code: domain.CodeUsage, Message: "original backup file port intent required"}
	}
	unlock, err := e.LockNativeGC()
	if err != nil {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "native writer busy"}
	}
	defer unlock()

	op, err = e.Store.GetOperationByClientToken(token)
	reused := err == nil
	if !reused && (!isNotFound(err) || mode != "") {
		return op, err
	}
	var intent domain.BackupPortIntent
	if reused {
		if op.OpType != domain.OpBackupPort || op.VmID != vmID || op.ExpectedVmVersion == nil ||
			*op.ExpectedVmVersion != version || json.Unmarshal([]byte(op.Payload), &intent) != nil ||
			intent.UUID != port.UUID || intent.Present != present {
			return op, &policy.Error{Code: domain.CodeConflict, Message: "backup file port original intent differs"}
		}
		switch op.Status {
		case domain.OpSucceeded, domain.OpResolved, domain.OpFailed:
			return op, nil
		}
		if mode == "" {
			return idempotentReplay(op, "backup file port")
		}
	}

	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return op, err
	}
	if vm.Version != version {
		return op, &policy.Error{Code: domain.CodeOCC, Message: "backup file port VM version differs"}
	}
	if !reused {
		intent = domain.BackupPortIntent{UUID: port.UUID, Generation: vm.ActiveGenerationID, Present: present}
	}
	if vm.Name != port.Name || !intent.Matches(vm) {
		return op, &policy.Error{Code: domain.CodeOwnership, Message: "backup file port requires the pinned running VM and protected DATA"}
	}
	if err := ctx.Err(); err != nil {
		return op, err
	}
	if !reused {
		prior, err := port.Access(vm, nil)
		if err != nil {
			return op, err
		}
		if prior.Live != prior.Persistent {
			return op, &policy.Error{Code: domain.CodeConflict, Message: "backup file port differs between live and persistent XML"}
		}
		intent.Before = prior.Live
		body, _ := json.Marshal(intent)
		op, reused, err = e.Store.CreateOperation(domain.OpBackupPort, vmID, "backup_port_prepared", token, string(body), &version)
		if err != nil {
			return op, err
		}
		if reused {
			return idempotentReplay(op, "backup file port")
		}
		if err := e.Store.ClaimVMOp(vmID, op.OperationID, version); err != nil {
			fence, readErr := e.Store.FencingOpID(vmID)
			if readErr == nil && fence != op.OperationID {
				return e.failOp(op.OperationID, err)
			}
			return op, err
		}
	}
	fence, err := e.Store.FencingOpID(vmID)
	if err != nil {
		return op, err
	}
	if fence != op.OperationID {
		if mode == "observe" && op.Status == domain.OpPending {
			return e.failOp(op.OperationID, &policy.Error{Code: domain.CodeConflict, Message: "backup file port intent never acquired its fence"})
		}
		return op, &policy.Error{Code: domain.CodeConflict, Message: "backup file port requires its original VM fence"}
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)
	if op.Status == domain.OpPending {
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "backup_port_apply", "", "", vmID)
		if err != nil {
			return op, err
		}
	}

	observed, err := port.Access(vm, nil)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if mode == "" && !observed.Matches(intent.Before) {
		return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{Code: domain.CodeUnknownState, Message: "backup file port changed before write"})
	}
	if mode != "observe" && !observed.Matches(present) {
		if err := ctx.Err(); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		observed, err = port.Access(vm, &present)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	applied := observed.Matches(present)
	if !applied && (mode != "observe" || !observed.Matches(intent.Before)) {
		return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{Code: domain.CodeUnknownState, Message: "backup file port readback differs between live and persistent XML"})
	}
	_, done, err := e.Store.CompleteObservedBackupPort(vm, version, op.OperationID, !applied)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	return done, nil
}
