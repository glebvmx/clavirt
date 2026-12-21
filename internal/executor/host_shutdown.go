package executor

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type HostShutdownProofReader interface {
	ObserveHostShutdownProof(context.Context, domain.VmRecord, bool, string, string) (domain.HostShutdownDomainProof, error)
}

// HostShutdownDACRestoreVerifier proves the narrow libvirt DAC ownership
// transition after a previously running guest has stopped.
type HostShutdownDACRestoreVerifier interface {
	VerifyHostShutdownDACRestore(context.Context, domain.VmRecord, domain.HostShutdownDomainProof, domain.HostShutdownDomainProof) error
}

// PrepareHostShutdown is called only after request admission and GC are drained.
// It records no intent unless journal and native power state agree for all VMs.
func (e *Executor) PrepareHostShutdown(ctx context.Context, bootID, hostUUID string, topology ...map[string][]string) (store.HostShutdownCheckpoint, error) {
	var empty store.HostShutdownCheckpoint
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	previous, exists, err := e.Store.LoadHostShutdown()
	if err != nil {
		return empty, err
	}
	if exists && !previous.Finished() {
		if previous.HostUUID != hostUUID || len(topology) > 1 ||
			len(topology) == 1 && !reflect.DeepEqual(previous.Dependencies, topology[0]) {
			return empty, fmt.Errorf("existing host shutdown intent belongs to another host, boot or dependency graph")
		}
		if previous.BootID != bootID {
			return e.advanceInterruptedShutdown(ctx, previous, bootID, true)
		}
		return previous, nil
	}
	vms, err := e.Store.ListVMs()
	if err != nil {
		return empty, err
	}
	sort.Slice(vms, func(i, j int) bool {
		if vms[i].Name == vms[j].Name {
			return vms[i].VmID < vms[j].VmID
		}
		return vms[i].Name < vms[j].Name
	})
	if len(topology) > 1 {
		return empty, fmt.Errorf("multiple host shutdown dependency graphs")
	}
	var dependencies map[string][]string
	if len(topology) == 1 {
		dependencies = topology[0]
	} else {
		dependencies = make(map[string][]string)
		for _, vm := range vms {
			if vm.State == domain.VmActive {
				dependencies[vm.VmID] = nil
			}
		}
		if len(dependencies) > 1 {
			return empty, fmt.Errorf("host shutdown dependencies required for multiple active VMs")
		}
	}
	proofs, err := e.observeHostShutdownInventory(ctx, vms, dependencies)
	if err != nil {
		return empty, err
	}
	return e.Store.PrepareHostShutdown(bootID, hostUUID, vms, proofs, dependencies)
}

// CheckHostShutdown validates the current inventory without reserving a
// shutdown attempt. PrepareHostShutdown repeats these checks after draining.
func (e *Executor) CheckHostShutdown(ctx context.Context, dependencies map[string][]string) (int, error) {
	vms, err := e.Store.ListVMs()
	if err != nil {
		return 0, err
	}
	proofs, err := e.observeHostShutdownInventory(ctx, vms, dependencies)
	return len(proofs), err
}

func (e *Executor) observeHostShutdownInventory(ctx context.Context, vms []domain.VmRecord, dependencies map[string][]string) ([]domain.HostShutdownDomainProof, error) {
	if _, err := domain.OrderHostShutdownVMs(vms, dependencies); err != nil {
		return nil, err
	}
	var proofs []domain.HostShutdownDomainProof
	for _, vm := range vms {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := e.observeHostShutdownVM(vm); err != nil {
			return nil, fmt.Errorf("VM %s power: %w", vm.VmID, err)
		}
		if vm.State != domain.VmDestroyed {
			if e.HostShutdownProofs == nil {
				return nil, fmt.Errorf("host shutdown native proof unavailable")
			}
			proof, err := e.HostShutdownProofs.ObserveHostShutdownProof(ctx, vm, vm.State != domain.VmActive, "", "")
			if err != nil {
				return nil, fmt.Errorf("VM %s proof: %w", vm.VmID, err)
			}
			proofs = append(proofs, proof)
		}
	}
	return proofs, nil
}

func (e *Executor) observeHostShutdownVM(vm domain.VmRecord) error {
	if vm.State == domain.VmDestroyed && vm.LibvirtUUID == "" {
		return nil
	}
	if vm.State == domain.VmDestroyed {
		if err := e.checkPowerObservationVM(vm); err != nil {
			return err
		}
		node, err := e.acquirePowerNode(vm)
		if err != nil {
			return err
		}
		defer node.release()
		finder, ok := node.Runtime.(interface {
			FindByUUID(string) (host.Snapshot, error)
		})
		if !ok {
			return fmt.Errorf("destroyed VM %s UUID lookup unavailable", vm.VmID)
		}
		_, err = finder.FindByUUID(vm.LibvirtUUID)
		var missing *policy.Error
		if errors.As(err, &missing) && missing.Code == domain.CodeNotFound && missing.Details["signal"] == "NO_DOMAIN" {
			return e.checkPowerObservationVM(vm)
		}
		return fmt.Errorf("destroyed VM %s native absence is not confirmed", vm.VmID)
	}
	observed, err := e.ObservePowerVM(vm)
	if err != nil {
		return err
	}
	want := "shutoff"
	if vm.State == domain.VmActive {
		want = "running"
	} else if vm.State != domain.VmStopped && vm.State != domain.VmQuarantined {
		return fmt.Errorf("unsupported VM state %s", vm.State)
	}
	if observed.State != want {
		return fmt.Errorf("VM %s native power differs from journal", vm.VmID)
	}
	return nil
}

// StopHostShutdown uses only the immutable original checkpoint. An existing
// nonterminal or failed stop requires reconciliation rather than a new intent.
func (e *Executor) StopHostShutdown(ctx context.Context, bootID string) error {
	checkpoint, exists, err := e.Store.LoadHostShutdown()
	if err != nil {
		return err
	}
	if !exists || checkpoint.BootID != bootID {
		return fmt.Errorf("original host shutdown checkpoint unavailable")
	}
	ordered, err := domain.OrderHostShutdownVMs(checkpoint.VMs, checkpoint.Dependencies)
	if err != nil {
		return err
	}
	blocked := make(map[string]bool)
	var failures []error
	for i := len(ordered) - 1; i >= 0; i-- {
		before := ordered[i]
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if e.HostShutdownProgress != nil {
			e.HostShutdownProgress("Checking stop for", len(ordered)-i, len(ordered), before.Name)
		}
		var stopErr error
		if blocked[before.VmID] {
			stopErr = fmt.Errorf("a dependent VM did not stop")
		} else {
			stopErr = e.stopHostShutdownVM(checkpoint, before, len(ordered)-i, len(ordered))
		}
		if stopErr != nil {
			failures = append(failures, fmt.Errorf("VM %s: %w", before.VmID, stopErr))
			for _, dependency := range checkpoint.Dependencies[before.VmID] {
				blocked[dependency] = true
			}
		}
	}
	return errors.Join(failures...)
}

func (e *Executor) stopHostShutdownVM(checkpoint store.HostShutdownCheckpoint, before domain.VmRecord, index, total int) error {
	token := hostShutdownToken(checkpoint, before.VmID, "stop")
	op, err := e.LookupPowerIntent(domain.OpStop, before.VmID, before.Version, token)
	if err == nil {
		if op.Status != domain.OpSucceeded {
			return fmt.Errorf("original stop %s requires reconciliation", op.OperationID)
		}
		return e.verifyHostShutdownPower(before, domain.VmStopped, before.Version+1, "shutoff")
	}
	var notFound *policy.Error
	if !errors.As(err, &notFound) || notFound.Code != domain.CodeNotFound {
		return err
	}
	current, err := e.Store.GetVM(before.VmID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, before) {
		return fmt.Errorf("VM changed since shutdown checkpoint")
	}
	if e.HostShutdownProgress != nil {
		e.HostShutdownProgress("Stopping", index, total, before.Name)
	}
	op, err = e.Stop(before.VmID, before.Version, token)
	if err != nil {
		return err
	}
	if op.Status != domain.OpSucceeded {
		return fmt.Errorf("stop %s requires reconciliation", op.OperationID)
	}
	return nil
}

func hostShutdownToken(checkpoint store.HostShutdownCheckpoint, vmID, phase string) string {
	return domain.HostShutdownOperationToken(checkpoint.Authority, checkpoint.OperationScope(), vmID, phase)
}

// AbandonUntouchedHostShutdown recovers a same-boot owner restart only when
// no checkpointed VM was stopped or otherwise changed.
func (e *Executor) AbandonUntouchedHostShutdown(ctx context.Context, bootID string) error {
	checkpoint, exists, err := e.Store.LoadHostShutdown()
	if err != nil {
		return err
	}
	if !exists || checkpoint.Finished() || checkpoint.AttemptID == "" || bootID == "" || checkpoint.BootID != bootID || e.HostShutdownProofs == nil {
		return fmt.Errorf("untouched same-boot host shutdown checkpoint required")
	}
	for _, before := range checkpoint.VMs {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := e.Store.GetVM(before.VmID)
		if err != nil || !reflect.DeepEqual(current, before) {
			return fmt.Errorf("VM %s changed after shutdown checkpoint", before.VmID)
		}
		if err := e.observeHostShutdownVM(current); err != nil {
			return err
		}
		if before.State == domain.VmDestroyed {
			continue
		}
		found := false
		for _, original := range checkpoint.Proofs {
			if original.VMID != before.VmID {
				continue
			}
			observed, err := e.HostShutdownProofs.ObserveHostShutdownProof(ctx, before, before.State != domain.VmActive, "", "")
			if err != nil || !reflect.DeepEqual(observed, original) {
				return fmt.Errorf("VM %s native identity changed after shutdown checkpoint", before.VmID)
			}
			found = true
			break
		}
		if !found {
			return fmt.Errorf("VM %s shutdown proof unavailable", before.VmID)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return e.Store.AbandonUntouchedHostShutdown(checkpoint, bootID)
}

// ReconcileHostShutdown records observed cold stops before subnet restoration.
// It never invokes Start or Stop and never substitutes a fresh host dispatch.
func (e *Executor) ReconcileHostShutdown(ctx context.Context, bootID string) error {
	checkpoint, exists, err := e.Store.LoadHostShutdown()
	if err != nil {
		return err
	}
	if !exists || bootID == "" || checkpoint.BootID == bootID || checkpoint.Finished() {
		return fmt.Errorf("unfinished checkpoint from a previous boot required")
	}
	if e.HostShutdownProofs == nil {
		return fmt.Errorf("host shutdown native proof unavailable")
	}
	previousBoot, err := e.Store.HostShutdownStartBoot(checkpoint)
	if err != nil {
		return err
	}
	if previousBoot != "" && previousBoot != bootID {
		_, err = e.advanceInterruptedShutdown(ctx, checkpoint, bootID, false)
		return err
	}
	var failures []error
	for _, before := range checkpoint.VMs {
		if before.State != domain.VmActive {
			continue
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if err := e.reconcileHostShutdownVM(ctx, checkpoint, before, bootID); err != nil {
			failures = append(failures, fmt.Errorf("VM %s: %w", before.VmID, err))
		}
	}
	return errors.Join(failures...)
}

func (e *Executor) reconcileHostShutdownVM(ctx context.Context, checkpoint store.HostShutdownCheckpoint, before domain.VmRecord, bootID string) error {
	current, err := e.Store.GetVM(before.VmID)
	if err != nil {
		return err
	}
	if current.State == domain.VmStopped && current.Version == before.Version+1 || current.State == domain.VmActive && current.Version == before.Version+2 {
		expected := before
		expected.State, expected.Version = current.State, current.Version
		if !reflect.DeepEqual(current, expected) {
			return fmt.Errorf("VM differs from original checkpoint")
		}
		phase, opType, version := "stop", domain.OpStop, before.Version
		if current.State == domain.VmActive {
			phase, opType, version = "start", domain.OpStart, before.Version+1
		} else {
			if err := e.confirmHostShutdownStop(checkpoint, before); err != nil {
				return err
			}
			if err := e.verifyHostShutdownPower(before, domain.VmStopped, before.Version+1, "shutoff"); err != nil {
				return err
			}
			return e.verifyHostShutdownProof(ctx, checkpoint, before, true, bootID)
		}
		if err := e.Store.RecordHostShutdownStartBoot(checkpoint, before, bootID); err != nil {
			return err
		}
		op, err := e.LookupPowerIntent(opType, before.VmID, version, hostShutdownToken(checkpoint, before.VmID, phase))
		if err != nil || op.Status != domain.OpSucceeded {
			return fmt.Errorf("original %s is unconfirmed", phase)
		}
		if err := e.verifyHostShutdownPower(before, domain.VmActive, before.Version+2, "running"); err != nil {
			return err
		}
		return e.verifyHostShutdownProof(ctx, checkpoint, before, false, bootID)
	}
	if !reflect.DeepEqual(current, before) {
		return fmt.Errorf("VM differs from original checkpoint")
	}
	_, unlock, err := e.lockProjectPower(ctx, before, nil)
	if err != nil {
		return err
	}
	defer unlock()
	for _, original := range checkpoint.Proofs {
		if original.VMID != before.VmID {
			continue
		}
		observed, err := e.HostShutdownProofs.ObserveHostShutdownProof(ctx, before, true, original.Tap, checkpoint.BootID)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err = e.Store.ObserveHostShutdownStop(checkpoint, before, observed, bootID)
		return err
	}
	return fmt.Errorf("original host shutdown proof unavailable")
}

// StartHostShutdown starts only VMs with a confirmed stop from the original
// checkpoint. A failed VM does not prevent independent entries from proceeding.
func (e *Executor) StartHostShutdown(ctx context.Context, bootID string) error {
	checkpoint, exists, err := e.Store.LoadHostShutdown()
	if err != nil {
		return err
	}
	if !exists || bootID == "" || checkpoint.BootID == bootID {
		return fmt.Errorf("host shutdown checkpoint is not from a previous boot")
	}
	if checkpoint.AbortedBootID != "" {
		return fmt.Errorf("host shutdown checkpoint was abandoned")
	}
	if checkpoint.CompletedBootID != "" {
		return e.Store.CompleteHostShutdown(checkpoint, checkpoint.CompletedBootID)
	}
	ordered, err := domain.OrderHostShutdownVMs(checkpoint.VMs, checkpoint.Dependencies)
	if err != nil {
		return err
	}
	failed := make(map[string]bool)
	var failures []error
	for i, before := range ordered {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if e.HostShutdownProgress != nil {
			e.HostShutdownProgress("Checking", i+1, len(ordered), before.Name)
		}
		var startErr error
		for _, dependency := range checkpoint.Dependencies[before.VmID] {
			if failed[dependency] {
				startErr = fmt.Errorf("a required VM did not start")
				break
			}
		}
		if startErr == nil {
			startErr = e.startHostShutdownVM(ctx, checkpoint, before, bootID, i+1, len(ordered))
		}
		if startErr == nil && e.HostShutdownReadiness != nil {
			startErr = e.HostShutdownReadiness(ctx, before)
		}
		if startErr != nil {
			failed[before.VmID] = true
			failures = append(failures, fmt.Errorf("VM %s: %w", before.VmID, startErr))
		}
	}
	for _, before := range checkpoint.VMs {
		if before.State == domain.VmActive {
			continue
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if err := e.verifyUnchangedHostShutdownVM(ctx, checkpoint, before, bootID); err != nil {
			failures = append(failures, fmt.Errorf("VM %s: %w", before.VmID, err))
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	return e.Store.CompleteHostShutdown(checkpoint, bootID)
}

func (e *Executor) verifyUnchangedHostShutdownVM(ctx context.Context, checkpoint store.HostShutdownCheckpoint, before domain.VmRecord, bootID string) error {
	current, err := e.Store.GetVM(before.VmID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, before) {
		return fmt.Errorf("VM journal differs from shutdown checkpoint")
	}
	if err := e.observeHostShutdownVM(current); err != nil {
		return err
	}
	if before.State == domain.VmDestroyed {
		return nil
	}
	return e.verifyHostShutdownProof(ctx, checkpoint, before, true, bootID)
}

func (e *Executor) startHostShutdownVM(ctx context.Context, checkpoint store.HostShutdownCheckpoint, before domain.VmRecord, bootID string, index, total int) error {
	if err := e.confirmHostShutdownStop(checkpoint, before); err != nil {
		return err
	}
	token := hostShutdownToken(checkpoint, before.VmID, "start")
	start, err := e.LookupPowerIntent(domain.OpStart, before.VmID, before.Version+1, token)
	if err == nil {
		if err := e.Store.RecordHostShutdownStartBoot(checkpoint, before, bootID); err != nil {
			return err
		}
		if start.Status != domain.OpSucceeded {
			return fmt.Errorf("original start %s requires reconciliation", start.OperationID)
		}
		if err := e.verifyHostShutdownPower(before, domain.VmActive, before.Version+2, "running"); err != nil {
			return err
		}
		return e.verifyHostShutdownProof(ctx, checkpoint, before, false, bootID)
	}
	var notFound *policy.Error
	if !errors.As(err, &notFound) || notFound.Code != domain.CodeNotFound {
		return err
	}
	if err := e.verifyHostShutdownPower(before, domain.VmStopped, before.Version+1, "shutoff"); err != nil {
		return err
	}
	if err := e.verifyHostShutdownProof(ctx, checkpoint, before, true, bootID); err != nil {
		return err
	}
	if err := e.Store.RecordHostShutdownStartBoot(checkpoint, before, bootID); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.HostShutdownProgress != nil {
		e.HostShutdownProgress("Starting", index, total, before.Name)
	}
	start, err = e.Start(before.VmID, before.Version+1, token)
	if err != nil {
		return err
	}
	if start.Status != domain.OpSucceeded {
		return fmt.Errorf("start %s requires reconciliation", start.OperationID)
	}
	if err := e.verifyHostShutdownPower(before, domain.VmActive, before.Version+2, "running"); err != nil {
		return err
	}
	return e.verifyHostShutdownProof(ctx, checkpoint, before, false, bootID)
}

func (e *Executor) confirmHostShutdownStop(checkpoint store.HostShutdownCheckpoint, before domain.VmRecord) error {
	stop, err := e.LookupPowerIntent(domain.OpStop, before.VmID, before.Version, hostShutdownToken(checkpoint, before.VmID, "stop"))
	if err != nil {
		return fmt.Errorf("original stop requires reconciliation")
	}
	if stop.Status == domain.OpSucceeded {
		return nil
	}
	if stop.Status != domain.OpFailed {
		return fmt.Errorf("original stop requires reconciliation")
	}
	observed, err := e.LookupPowerIntent(domain.OpStop, before.VmID, before.Version, hostShutdownToken(checkpoint, before.VmID, "observe"))
	if err != nil || observed.Status != domain.OpSucceeded || observed.Stage != "host_shutdown_cold_observed" {
		return fmt.Errorf("failed stop requires an original cold observation")
	}
	return nil
}

func (e *Executor) verifyHostShutdownProof(ctx context.Context, checkpoint store.HostShutdownCheckpoint, before domain.VmRecord, cold bool, bootID string) error {
	_, err := e.checkedHostShutdownProof(ctx, checkpoint, before, cold, bootID)
	return err
}

func (e *Executor) checkedHostShutdownProof(ctx context.Context, checkpoint store.HostShutdownCheckpoint, before domain.VmRecord, cold bool, bootID string) (domain.HostShutdownDomainProof, error) {
	var empty domain.HostShutdownDomainProof
	if e.HostShutdownProofs == nil {
		return empty, fmt.Errorf("host shutdown native proof unavailable")
	}
	for _, original := range checkpoint.Proofs {
		if original.VMID != before.VmID {
			continue
		}
		observed, err := e.HostShutdownProofs.ObserveHostShutdownProof(ctx, before, cold, "", "")
		if err != nil {
			return empty, err
		}
		if observed.BootID != bootID {
			return empty, fmt.Errorf("host shutdown proof boot identity differs")
		}
		original = original.ForBoot(observed)
		verified := original
		verified.BootID = bootID
		if !cold {
			verified.Tap = observed.Tap
		}
		observed.BootID = original.BootID
		// TAP names are transient and can be reused by another VM after boot.
		observed.Tap = original.Tap
		if reflect.DeepEqual(observed, original) {
			return verified, nil
		}
		// Only a cold proof for a VM that was active may use a verified DAC
		// restore. Every non-ownership field remains an exact checkpoint match.
		if cold && before.State == domain.VmActive && len(original.Protected) == len(observed.Protected) {
			normalized := observed
			normalized.Protected = append([]domain.HostShutdownFileIdentity(nil), observed.Protected...)
			changed := false
			for i := range normalized.Protected {
				if normalized.Protected[i].UID != original.Protected[i].UID || normalized.Protected[i].GID != original.Protected[i].GID {
					changed = true
					normalized.Protected[i].UID = original.Protected[i].UID
					normalized.Protected[i].GID = original.Protected[i].GID
				}
			}
			if changed && reflect.DeepEqual(normalized, original) {
				if verifier, ok := e.HostShutdownProofs.(HostShutdownDACRestoreVerifier); ok {
					if err := verifier.VerifyHostShutdownDACRestore(ctx, before, original, observed); err == nil {
						return verified, nil
					}
				}
			}
		}
		return empty, fmt.Errorf("VM persistent XML or protected file identity changed")
	}
	return empty, fmt.Errorf("original host shutdown proof unavailable")
}

func (e *Executor) verifyHostShutdownPower(before domain.VmRecord, state domain.VmState, version int, nativeState string) error {
	current, err := e.Store.GetVM(before.VmID)
	if err != nil {
		return err
	}
	expected := before
	expected.State = state
	expected.Version = version
	if !reflect.DeepEqual(current, expected) {
		return fmt.Errorf("VM journal differs from shutdown checkpoint")
	}
	observed, err := e.ObservePowerVM(current)
	if err != nil || observed.State != nativeState {
		return fmt.Errorf("VM native state differs from shutdown checkpoint")
	}
	return nil
}

// The owner holds admission closed and serializes recovery with shutdown. A new
// boot must prove the whole inventory cold. A shutdown during recovery may
// keep confirmed live starts in the stop set, in the original dependency order.
func (e *Executor) advanceInterruptedShutdown(ctx context.Context, cp store.HostShutdownCheckpoint, boot string, stopping bool) (store.HostShutdownCheckpoint, error) {
	var empty store.HostShutdownCheckpoint
	startBoot, err := e.Store.HostShutdownStartBoot(cp)
	if err != nil {
		return empty, err
	}
	active := 0
	for _, v := range cp.VMs {
		if v.State == domain.VmActive {
			active++
		}
	}
	// One network lock covers the entire project. Keep it through the journal CAS.
	for _, v := range cp.VMs {
		if v.SubnetID != "" && v.State == domain.VmActive {
			_, unlock, err := e.lockProjectPower(ctx, v, nil)
			if err != nil {
				return empty, err
			}
			defer unlock()
			break
		}
	}
	observations := make(map[string]store.HostShutdownObservation, active)
	for _, v := range cp.VMs {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		if v.State != domain.VmActive {
			if err := e.verifyUnchangedHostShutdownVM(ctx, cp, v, boot); err != nil {
				return empty, err
			}
			continue
		}
		if e.HostShutdownProgress != nil {
			e.HostShutdownProgress("Checking", len(observations)+1, active, v.Name)
		}
		if err := e.confirmHostShutdownStop(cp, v); err != nil {
			return empty, err
		}
		current, err := e.Store.GetVM(v.VmID)
		if err != nil {
			return empty, err
		}
		running := stopping && startBoot == boot && current.State == domain.VmActive
		state := "shutoff"
		if running {
			state = "running"
		}
		if err = e.verifyHostShutdownPower(v, current.State, current.Version, state); err != nil {
			return empty, fmt.Errorf("VM %s: %w", v.VmID, err)
		}
		proof, err := e.checkedHostShutdownProof(ctx, cp, v, !running, boot)
		if err != nil {
			return empty, fmt.Errorf("VM %s: %w", v.VmID, err)
		}
		observations[v.VmID] = store.HostShutdownObservation{Proof: proof, Running: running, Version: current.Version}
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return e.Store.AdvanceHostShutdown(cp, boot, stopping, observations)
}
