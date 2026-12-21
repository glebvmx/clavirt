package executor

import (
	"context"
	"encoding/json"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// Resume the same fenced power intent; an observation matching the journal is
// not proof that a delayed ACPI request had no effect and cannot release a claim.
func (e *Executor) resumeBlockedPower(spec ResolveBlockedSpec, op domain.Operation) (domain.Operation, error) {
	return e.resumeBlockedPowerWithHooks(spec, op, nil)
}
func (e *Executor) resumeBlockedPowerWithHooks(spec ResolveBlockedSpec, op domain.Operation, hooks *powerRunHooks) (domain.Operation, error) {
	if hooks != nil {
		if err := hooks.before(); err != nil {
			return op, err
		}
	}
	vm, err := e.loadPowerVM(spec.VmID)
	if err != nil {
		return op, err
	}
	if op.VmID != vm.VmID {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "power operation VM mismatch"}
	}
	if op.Status == domain.OpSucceeded {
		return op, nil
	}
	if vm.Version != spec.ExpectedVersion {
		return op, &policy.Error{Code: domain.CodeOCC, Message: "vm version mismatch"}
	}
	if vm.LibvirtUUID == "" || (vm.State != domain.VmActive && vm.State != domain.VmStopped) {
		return op, &policy.Error{Code: domain.CodeUnknownState, Message: "power runtime or VM identity unavailable"}
	}
	ctx := context.Background()
	subnet, unlock, err := e.lockProjectPower(ctx, vm, hooks)
	if err != nil {
		return op, err
	}
	defer unlock()
	if op.OpType == domain.OpStart {
		if err := e.verifySSDStart(vm); err != nil {
			return op, err
		}
		if err := e.requireIPReservationBeforeStart(vm); err != nil {
			return op, err
		}
	}
	pinnedVM := vm
	node, err := e.acquirePowerNode(vm)
	if err != nil {
		return op, err
	}
	defer node.release()
	if err := e.checkIPReservationPowerResume(pinnedVM, op.OperationID, node.HostUUID); err != nil {
		return op, err
	}
	if hooks != nil && hooks.node != nil {
		if err := hooks.node(vm, node); err != nil {
			return op, err
		}
	}
	binding, bound, err := e.Store.PowerBinding(op.OperationID)
	if err != nil {
		return op, err
	}
	want := store.PowerNodeBinding{NodeID: vm.NodeID, HostUUID: node.HostUUID, LibvirtUUID: vm.LibvirtUUID, Name: vm.Name}
	if (bound && binding != want) || (!bound && (e.ColdMigrateNodes != nil || e.PowerNodes != nil || subnet != nil)) {
		return op, &policy.Error{Code: domain.CodeOwnership, Message: "power recovery backend differs from original durable binding"}
	}

	// Reserve process liveness before the durable CAS, so reconcile or a second
	// resume cannot race the returning original owner or this resumed owner.
	e.liveMu.Lock()
	if _, live := e.liveOps[op.OperationID]; live {
		e.liveMu.Unlock()
		return op, &policy.Error{Code: domain.CodeConflict, Message: "power owner is still executing"}
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[op.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(op.OperationID)
	obs, err := node.Runtime.Inspect(vm.Name, vm.LibvirtUUID)
	if err != nil {
		return op, err
	}
	if obs.UUID != vm.LibvirtUUID || obs.Name != vm.Name || (obs.State != "running" && obs.State != "shutoff") {
		return op, &policy.Error{Code: domain.CodeUnknownState, Message: "power observation identity/state unavailable"}
	}
	retryGuestShutdown := spec.RetryGuestShutdown && obs.State == "running"
	if spec.RetryGuestShutdown && (subnet == nil || op.OpType != domain.OpStop ||
		vm.State != domain.VmActive || op.Stage != "ambiguous_host_outcome" ||
		op.ErrorCode != string(domain.CodeUnknownState) ||
		op.ErrorMessage != host.ShutoffWaitTimeout(vm.Name, vm.LibvirtUUID, "running").Message) {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "original subnet shutoff timeout required"}
	}
	resumeClosedStart := false
	if subnet != nil {
		if op.OpType == domain.OpStart && obs.State == "shutoff" &&
			op.Stage == "ambiguous_host_outcome" && op.ErrorCode == string(domain.CodeUnknownState) {
			failed, supported := subnet.(interface {
				CheckFailedProjectStart(context.Context, domain.VmRecord, string) error
			})
			if !supported || failed.CheckFailedProjectStart(ctx, vm, op.ErrorMessage) != nil {
				return op, &policy.Error{Code: domain.CodeUnknownState, Message: "original closed start failure cannot be verified"}
			}
			if err := e.Policy.AssertCanStartStop(vm); err != nil {
				return op, err
			}
			resumeClosedStart = true
		} else if retryGuestShutdown {
			closed, supported := subnet.(interface {
				CheckClosedProjectStop(context.Context, domain.VmRecord) error
			})
			if !supported || closed.CheckClosedProjectStop(ctx, vm) != nil {
				return op, &policy.Error{Code: domain.CodeUnknownState, Message: "original stop's closed subnet port cannot be verified"}
			}
		} else if err := subnet.ObserveProjectPower(ctx, vm, op.OpType == domain.OpStart); err != nil {
			return op, &policy.Error{Code: domain.CodeUnknownState, Message: "original subnet power postimage cannot be verified"}
		}
	}
	var observation any = obs
	if retryGuestShutdown {
		observation = struct {
			host.Snapshot
			RetryGuestShutdown bool `json:"retry_guest_shutdown"`
		}{Snapshot: obs, RetryGuestShutdown: true}
	}
	raw, err := json.Marshal(observation)
	if err != nil {
		return op, err
	}
	op, err = e.Store.ResumeBlockedPower(vm, op.OperationID, string(raw))
	if err != nil {
		return op, err
	}
	target, nextState, confirm := "running", domain.VmActive, "host_confirm_running"
	if op.OpType == domain.OpStop {
		target, nextState, confirm = "shutoff", domain.VmStopped, "host_confirm_shutoff"
	}
	guard := func() error {
		if err := e.checkIPReservationPower(pinnedVM, op.OperationID, node.HostUUID); err != nil {
			return err
		}
		if hooks == nil {
			return nil
		}
		if err := hooks.before(); err != nil {
			return err
		}
		if hooks.claimed != nil {
			return hooks.claimed(op.OperationID)
		}
		return nil
	}
	if err = guard(); err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	if obs.State != target {
		if subnet != nil && !resumeClosedStart && !retryGuestShutdown {
			return e.ambiguousOutcome(op.OperationID, vm.VmID, &policy.Error{Code: domain.CodeUnknownState, Message: "subnet power recovery cannot dispatch another host action"})
		}
		if op.OpType == domain.OpStart {
			_, err = node.Runtime.Start(vm.Name, vm.LibvirtUUID)
		} else {
			_, err = node.Runtime.Stop(vm.Name, vm.LibvirtUUID)
		}
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
		}
	}
	if err = guard(); err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{ExpectStatus: domain.OpRunning, ExpectStage: op.Stage, Status: domain.OpRunning, Stage: confirm, VmID: vm.VmID})
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	if op.OpType == domain.OpStart {
		obs, err = node.Runtime.WaitRunning(vm.Name, vm.LibvirtUUID)
	} else {
		obs, err = node.Runtime.WaitShutoff(vm.Name, vm.LibvirtUUID)
	}
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	if obs.UUID != vm.LibvirtUUID || obs.State != target {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, &policy.Error{Code: domain.CodeUnknownState, Message: "resumed power outcome unconfirmed"})
	}
	if err = guard(); err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	if subnet != nil {
		if resumeClosedStart {
			if err := subnet.ConfigureProjectPort(ctx, vm, true); err != nil {
				return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
			}
		}
		if err := subnet.ObserveProjectPower(ctx, vm, op.OpType == domain.OpStart); err != nil {
			return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
		}
	}
	vm.State = nextState
	_, op, err = e.Store.CompleteClaimedOp(vm, spec.ExpectedVersion, op.OperationID)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	return op, nil
}
