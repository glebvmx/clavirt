package executor

import (
	"context"
	"encoding/json"
	"os"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) volumeCold(vm domain.VmRecord) error {
	if e.Host == nil {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "cold volume Host reader required"}
	}
	if vm.State != domain.VmStopped || vm.LibvirtUUID == "" {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "volume VM must already be stopped"}
	}
	snap, err := e.Host.Inspect(vm.Name, vm.LibvirtUUID)
	if err != nil {
		return err
	}
	if snap.UUID != vm.LibvirtUUID || snap.Name != vm.Name || snap.State != "shutoff" {
		return &policy.Error{Code: domain.CodeOwnership, Message: "volume cold identity/state differs"}
	}
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "native DATA guard required"}
	}
	if err := p.AssertColdVolume(vm.Name, vm.LibvirtUUID); err != nil {
		return err
	}
	return nil
}

func (e *Executor) volumeIsolation(ctx context.Context, p provisioner.VolumePlan) error {
	if e.ImportSource == nil {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "local peer dependency readers required for DATA"}
	}
	// Detached/retained journal volumes are owners too; domain XML alone
	// cannot discover them. Refuse both identical paths and inode aliases.
	owners, err := e.Store.ListVMs()
	if err != nil {
		return err
	}
	sourceInfo, err := os.Stat(p.Source.Path)
	if err != nil {
		return err
	}
	for _, owner := range owners {
		if owner.VmID == p.VM.VmID {
			continue
		}
		for _, volume := range owner.Volumes {
			if volume.Path == p.Source.Path || (p.TargetPath != "" && volume.Path == p.TargetPath) {
				return &policy.Error{Code: domain.CodeOwnership, Message: "DATA path reserved by another journal owner"}
			}
			if volume.Path == "" {
				continue
			}
			other, err := os.Stat(volume.Path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			if os.SameFile(sourceInfo, other) {
				return &policy.Error{Code: domain.CodeOwnership, Message: "DATA inode reserved by another journal owner"}
			}
		}
	}
	paths := []string{p.Source.Path}
	if p.TargetPath != "" {
		paths = append(paths, p.TargetPath)
	}
	if _, err := importvm.CheckRestoreIsolation(ctx, *e.ImportSource, p.VM.LibvirtUUID, p.VM.Name, paths); err != nil {
		return &policy.Error{Code: domain.CodeOwnership, Message: "DATA dependency isolation refused", Details: map[string]any{"reason": err.Error()}}
	}
	_, disks, err := provisioner.ParseDomainDisks(p.BeforeXML)
	if err != nil {
		return err
	}
	source, err := os.Stat(p.Source.Path)
	if err != nil {
		return err
	}
	sourceTarget := p.Request.DataTarget()
	if p.Request.Action == domain.SecondaryDataCreate {
		sourceTarget = "vdb"
	}
	for _, disk := range disks {
		if disk.Target == sourceTarget || disk.Device != "disk" {
			continue
		}
		chain, err := e.ImportSource.PeerChain(ctx, disk.File, "qcow2")
		if err != nil {
			return err
		}
		for _, im := range chain {
			st, err := os.Stat(im.Filename)
			if err != nil {
				return err
			}
			if os.SameFile(source, st) {
				return &policy.Error{Code: domain.CodeOwnership, Message: "DATA is a dependency of owner's other disk"}
			}
		}
	}
	return nil
}

// ExecuteVolume uses one existing operation journal and VM fence. reconcile is
// empty, "complete" or "abort"; the latter two observe only, never retry effects.
func (e *Executor) ExecuteVolume(ctx context.Context, r provisioner.VolumeRequest, reconcile string) (domain.Operation, error) {
	var op domain.Operation
	if err := e.denyIfHostMutate(); err != nil {
		return op, err
	}
	if err := provisioner.ValidateVolumeRequest(r); err != nil {
		return op, err
	}
	if reconcile != "" && reconcile != "complete" && reconcile != "abort" {
		return op, &policy.Error{Code: domain.CodeUsage, Message: "invalid volume reconciliation"}
	}
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || p == nil {
		return op, &policy.Error{Code: domain.CodePolicyDeny, Message: "cold native DATA provisioner required"}
	}
	if e.Store.ProjectScoped() {
		pin := p.ProjectSecondaryData
		if pin == nil || pin.VMID != r.VMID ||
			(r.Action != domain.SecondaryDataCreate && r.Action != "promote") ||
			(r.Action == "promote" && r.VolumeID != domain.SecondaryDataID) {
			return op, &policy.Error{Code: domain.CodePolicyDeny, Message: "volume action outside the pinned project migration"}
		}
	}
	payloadBytes, _ := json.Marshal(r)
	payload := string(payloadBytes)
	prior, err := e.Store.GetOperationByClientToken(r.Token)
	if err == nil {
		if prior.OpType != domain.OpVolume || prior.VmID != r.VMID || prior.Payload != payload {
			return prior, &policy.Error{Code: domain.CodeConflict, Message: "volume token intent differs"}
		}
		if prior.Status == domain.OpSucceeded || prior.Status == domain.OpResolved {
			if (reconcile == "abort" && prior.Status == domain.OpSucceeded) || (reconcile == "complete" && prior.Status == domain.OpResolved) {
				return prior, &policy.Error{Code: domain.CodeConflict, Message: "volume intent terminal in another direction"}
			}
			return prior, nil
		}
		if reconcile == "" {
			return idempotentReplay(prior, "volume")
		}
		if prior.Status != domain.OpRunning && prior.Status != domain.OpBlocked {
			return prior, &policy.Error{Code: domain.CodeConflict, Message: "volume intent has no fenced host outcome"}
		}
		raw, err := e.Store.VolumePlan(prior.OperationID)
		if err != nil {
			return prior, err
		}
		var plan provisioner.VolumePlan
		if json.Unmarshal([]byte(raw), &plan) != nil || plan.Request != r {
			return prior, &policy.Error{Code: domain.CodeOwnership, Message: "volume plan binding differs"}
		}
		lock, err := p.LockVolume(plan)
		if err != nil {
			return prior, err
		}
		defer lock.Close()
		runningSecondary := reconcile == "complete" && e.Store.ProjectScoped() &&
			r.Action == domain.SecondaryDataCreate && prior.Status == domain.OpBlocked
		if runningSecondary {
			fence, err := e.Store.FencingOpID(plan.VM.VmID)
			if err != nil || fence != prior.OperationID {
				return prior, &policy.Error{Code: domain.CodeConflict, Message: "secondary DATA fence differs"}
			}
			if e.Host == nil {
				return prior, &policy.Error{Code: domain.CodePolicyDeny, Message: "native runtime observer required"}
			}
			before, err := e.Host.Inspect(plan.VM.Name, plan.VM.LibvirtUUID)
			if err != nil || before.State != "running" || before.UUID != plan.VM.LibvirtUUID || before.Name != plan.VM.Name {
				return prior, &policy.Error{Code: domain.CodeOwnership, Message: "running VM observation differs"}
			}
			if err := e.volumeIsolation(ctx, plan); err != nil {
				return prior, err
			}
			vm, err := p.ObserveRunningSecondary(ctx, plan)
			if err != nil {
				return prior, err
			}
			after, err := e.Host.Inspect(plan.VM.Name, plan.VM.LibvirtUUID)
			if err != nil || after.State != "running" || after.UUID != before.UUID || after.Name != before.Name {
				return prior, &policy.Error{Code: domain.CodeOwnership, Message: "running VM changed during observation"}
			}
			_, done, err := e.Store.CompleteObservedVolume(vm, r.Version, prior.OperationID, false)
			return done, err
		}
		if err := e.volumeFenceCold(prior, plan); err != nil {
			return prior, err
		}
		if err := e.volumeIsolation(ctx, plan); err != nil {
			return prior, err
		}
		vm, err := p.ObserveVolume(ctx, plan, lock, reconcile == "abort")
		if err != nil {
			return prior, err
		}
		_, done, err := e.Store.CompleteObservedVolume(vm, r.Version, prior.OperationID, reconcile == "abort")
		return done, err
	}
	if !isNotFound(err) {
		return op, err
	}
	if reconcile != "" {
		return op, &policy.Error{Code: domain.CodeNotFound, Message: "original volume intent absent"}
	}
	vm, err := e.loadAndDenyHostMutate(r.VMID)
	if err != nil {
		return op, err
	}
	if vm.Version != r.Version {
		return op, &policy.Error{Code: domain.CodeOCC, Message: "volume VM version differs"}
	}
	if err := e.volumeCold(vm); err != nil {
		return op, err
	}
	ev := r.Version
	op, reused, err := e.Store.CreateOperation(domain.OpVolume, r.VMID, "volume_admit", r.Token, payload, &ev)
	if err != nil {
		return op, err
	}
	if reused {
		return idempotentReplay(op, "volume")
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)
	plan, err := p.PlanVolume(vm, r)
	if err != nil {
		return e.failOp(op.OperationID, err)
	}
	if err := e.volumeIsolation(ctx, plan); err != nil {
		return e.failOp(op.OperationID, err)
	}
	raw, err := provisioner.VolumePlanJSON(plan)
	if err != nil {
		return e.failOp(op.OperationID, err)
	}
	if err := e.Store.SaveVolumePlan(op.OperationID, raw); err != nil {
		return e.failOp(op.OperationID, err)
	}
	if err := e.Store.ClaimVMOp(vm.VmID, op.OperationID, r.Version); err != nil {
		return e.failOp(op.OperationID, err)
	}
	op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{ExpectStatus: domain.OpPending, ExpectStage: "volume_admit", Status: domain.OpRunning, Stage: "host_provision", VmID: vm.VmID})
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	lock, err := p.LockVolume(plan)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	defer lock.Close()
	recheck := func() error {
		if err := e.volumeFenceCold(op, plan); err != nil {
			return err
		}
		return e.volumeIsolation(ctx, plan)
	}
	if err := p.ApplyVolume(ctx, plan, lock, recheck); err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	if e.FaultHold != nil {
		e.FaultHold("after_host_effect")
	}
	if err := recheck(); err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	updated, err := p.ObserveVolume(ctx, plan, lock, false)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	_, done, err := e.Store.CompleteObservedVolume(updated, r.Version, op.OperationID, false)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vm.VmID, err)
	}
	return done, nil
}

func (e *Executor) volumeFenceCold(op domain.Operation, p provisioner.VolumePlan) error {
	fence, err := e.Store.FencingOpID(p.VM.VmID)
	if err != nil {
		return err
	}
	if fence != op.OperationID {
		return &policy.Error{Code: domain.CodeConflict, Message: "volume fence not owned"}
	}
	return e.volumeCold(p.VM)
}

func (e *Executor) verifySSDStart(vm domain.VmRecord) error {
	for _, volume := range vm.Volumes {
		if volume.Profile == domain.SecondaryDataProfile {
			p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
			if !ok {
				return &policy.Error{Code: domain.CodePolicyDeny, Message: "secondary DATA observer unavailable"}
			}
			return p.VerifySecondaryDataStart(vm)
		}
	}
	return nil
}
