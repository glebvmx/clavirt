package executor

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

type BridgePortRuntime struct {
	VMID    string
	UUID    string
	Hash    string
	Observe func(vm domain.VmRecord) (string, error)
	// ObserveRecovery may inspect an inactive committed subnet, but is called
	// only for the original fenced operation in explicit observe-only mode.
	ObserveRecovery func(vm domain.VmRecord) (string, error)
	Apply           func(vm domain.VmRecord, present bool) error
}

func (e *Executor) ExecuteBridgePort(ctx context.Context, vmID string, version int, token string, present, observe bool) (domain.Operation, error) {
	var empty domain.Operation
	port := e.BridgePort
	if port == nil || port.VMID != vmID {
		port = e.VMBridgePorts[vmID]
	}
	if port == nil || e.LockNativeGC == nil || e.DenyHostMutate || vmID != port.VMID {
		return empty, &policy.Error{Code: domain.CodePolicyDeny, Message: "native project bridge port unavailable"}
	}
	unlock, err := e.LockNativeGC()
	if err != nil {
		return empty, &policy.Error{Code: domain.CodeConflict, Message: "native writer busy"}
	}
	defer unlock()

	target := ""
	if present {
		target = port.Hash
	}
	op, err := e.Store.GetOperationByClientToken(token)
	reused := err == nil
	if !reused && (!isNotFound(err) || observe) {
		return op, err
	}
	var intent domain.BridgePortIntent
	if reused {
		if op.OpType != domain.OpBridgePort || op.VmID != vmID || op.ExpectedVmVersion == nil ||
			*op.ExpectedVmVersion != version || json.Unmarshal([]byte(op.Payload), &intent) != nil ||
			intent.After != target || intent.UUID != port.UUID ||
			(intent.Before != "" && intent.Before != port.Hash) {
			return op, &policy.Error{Code: domain.CodeConflict, Message: "bridge port original intent differs"}
		}
		if op.Status == domain.OpResolved || op.Status == domain.OpFailed {
			return op, nil
		}
		if !observe || op.Status == domain.OpSucceeded {
			return idempotentReplay(op, "bridge port")
		}
	}
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return op, err
	}
	if vm.Version != version {
		return op, &policy.Error{Code: domain.CodeOCC, Message: "bridge port VM version differs"}
	}
	if !reused {
		intent = domain.BridgePortIntent{UUID: port.UUID, Generation: vm.ActiveGenerationID, Before: vm.BridgePortHash, After: target}
	}
	if !intent.Matches(vm) || (intent.Before != "" && intent.Before != port.Hash) {
		return op, &policy.Error{Code: domain.CodeOwnership, Message: "bridge port requires the pinned stopped VM with protected DATA"}
	}
	if err := ctx.Err(); err != nil {
		return op, err
	}
	if !reused {
		before, err := port.Observe(vm)
		if err != nil || before != intent.Before {
			return op, &policy.Error{Code: domain.CodeConflict, Message: "native bridge port differs from the journal"}
		}
		raw, _ := json.Marshal(intent)
		op, reused, err = e.Store.CreateOperation(domain.OpBridgePort, vmID, "bridge_port_prepared", token, string(raw), &version)
		if err != nil {
			return op, err
		}
		if reused {
			return idempotentReplay(op, "bridge port")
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
		if observe && op.Status == domain.OpPending {
			return e.failOp(op.OperationID, fmt.Errorf("bridge intent never acquired its fence"))
		}
		return op, &policy.Error{Code: domain.CodeConflict, Message: "bridge port requires its original VM fence"}
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)
	if !observe || op.Status == domain.OpPending {
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "bridge_port_observe", "", "", vmID)
		if err != nil {
			return op, err
		}
	}
	if !observe {
		before, err := port.Observe(vm)
		if err != nil || before != intent.Before {
			return e.ambiguousOutcome(op.OperationID, vmID, fmt.Errorf("bridge port binding changed before write"))
		}
		if err := ctx.Err(); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		if err := port.Apply(vm, present); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		if e.FaultHold != nil {
			e.FaultHold("after_host_effect")
		}
	}
	readback := port.Observe
	if observe && port.ObserveRecovery != nil {
		readback = port.ObserveRecovery
	}
	after, err := readback(vm)
	if err != nil || (after != target && (!observe || after != intent.Before)) {
		return e.ambiguousOutcome(op.OperationID, vmID, fmt.Errorf("bridge port readback differs from original intent"))
	}
	vm.BridgePortHash = after
	_, done, err := e.Store.CompleteObservedBridgePort(vm, version, op.OperationID, after != target)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	return done, nil
}
