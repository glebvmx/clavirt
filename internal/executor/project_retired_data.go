package executor

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) SetRetiredDataHold(vmID, volumeID string, version int, token string, hold bool) (domain.Operation, error) {
	if err := e.denyIfHostMutate(); err != nil {
		return domain.Operation{}, err
	}
	if !e.Store.ProjectScoped() {
		return domain.Operation{}, retirementDeny("retired DATA requires project authority")
	}
	kind := domain.OpReleaseRetiredData
	if hold {
		kind = domain.OpHoldRetiredData
	}
	payload := protectionIntent(volumeID, version)
	if prior, err := e.Store.GetOperationByClientToken(token); err == nil {
		if err := store.MatchExistingClientToken(prior, kind, vmID, payload); err != nil {
			return prior, err
		}
		if prior.Status != domain.OpPending {
			return idempotentReplay(prior, "retired DATA hold")
		}
	} else if !isNotFound(err) {
		return domain.Operation{}, err
	}
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	if vm.Version != version {
		return domain.Operation{}, &policy.Error{Code: domain.CodeOCC, Message: "retired DATA VM version changed"}
	}
	i := slices.IndexFunc(vm.RetiredData, func(d domain.RetiredData) bool { return d.VolumeID == volumeID })
	if i < 0 || vm.RetiredData[i].Collected || vm.RetiredData[i].Held == hold {
		return domain.Operation{}, &policy.Error{Code: domain.CodeConflict, Message: "retired DATA hold cannot change in this state"}
	}
	if fence, err := e.Store.FencingOpID(vmID); err != nil || fence != "" {
		if err == nil {
			err = &policy.Error{Code: domain.CodeConflict, Message: "retired DATA VM has a running operation"}
		}
		return domain.Operation{}, err
	}
	now := e.Policy.Clock()
	if math.IsNaN(now) || math.IsInf(now, 0) || now <= 0 {
		return domain.Operation{}, retirementDeny("retired DATA clock unavailable")
	}
	op, reused, err := e.Store.CreateOperation(kind, vmID, "retired_data_hold", token, payload, &version)
	if err != nil {
		return op, err
	}
	if reused && op.Status != domain.OpPending {
		return idempotentReplay(op, "retired DATA hold")
	}
	vm.RetiredData[i].Held = hold
	if !hold {
		vm.RetiredData[i].NotBefore = math.Ceil(max(now, op.CreatedAt)) + domain.RetiredDataRetentionSeconds
	}
	return e.completeProjectRetirement(vm, op, version)
}

// ReadRetiredDataGCReason resolves an expired timer against the current journal
// and host inventory without claiming the volume.
func (e *Executor) ReadRetiredDataGCReason(ctx context.Context, vm domain.VmRecord, data domain.RetiredData) string {
	if data.Collected {
		return "collected"
	}
	if data.Held {
		return "owner_hold"
	}
	if vm.State != domain.VmDestroyed {
		return "waiting_for_os_gc"
	}
	if e.Policy.Clock() < data.NotBefore {
		return "retention"
	}
	fence, err := e.Store.FencingOpID(vm.VmID)
	if err != nil {
		return "inventory_unavailable"
	}
	if fence != "" {
		op, err := e.Store.GetOperation(fence)
		if err == nil && op.OpType == domain.OpCollectRetiredData {
			return "collection_dispatched"
		}
		return "operation_in_progress"
	}
	volume, err := e.Store.CheckRetiredDataBinding(vm, data.VolumeID)
	if err != nil {
		return "journal_dependency_or_inventory"
	}
	if _, err := e.checkRetiredDataFile(ctx, vm, volume.Volume, data.IdentitySHA256, false); err != nil {
		return "native_dependency_or_inventory"
	}
	return "eligible"
}

func (e *Executor) CollectRetiredData(ctx context.Context, vmID, volumeID string) error {
	return e.collectRetiredData(ctx, vmID, volumeID, 0, time.Time{})
}

func (e *Executor) collectRetiredData(ctx context.Context, vmID, volumeID string, version int, until time.Time) error {
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return err
	}
	if e.LockNativeGC == nil {
		return retirementDeny("native GC exclusion required for retired DATA")
	}
	unlock, err := e.lockGC()
	if err != nil {
		return err
	}
	defer unlock()
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(vm.RetiredData, func(d domain.RetiredData) bool { return d.VolumeID == volumeID })
	if !until.IsZero() && (vm.Version != version || !domain.RetirementWindowOpen(until) ||
		vm.State != domain.VmDestroyed || index < 0 || vm.RetiredData[index].Held || vm.RetiredData[index].Collected) {
		return retirementDeny("emergency DATA identity, hold or window changed")
	}
	if vm.State != domain.VmDestroyed || index < 0 {
		return nil
	}
	data := vm.RetiredData[index]
	now := e.Policy.Clock()
	if data.Held || data.Collected || (now < data.NotBefore && !domain.RetirementWindowOpen(until)) {
		return nil
	}
	fence, err := e.Store.FencingOpID(vmID)
	if err != nil {
		return err
	}
	if !until.IsZero() && fence != "" {
		return retirementDeny("emergency DATA has an existing fence; inspect the original operation")
	}
	if fence == "" {
		binding, err := e.Store.CheckRetiredDataBinding(vm, volumeID)
		if err != nil {
			return err
		}
		if _, err := e.checkRetiredDataFile(ctx, vm, binding.Volume, data.IdentitySHA256, false); err != nil {
			return err
		}
		op, err := e.Store.BeginRetiredDataGC(vmID, volumeID, vm.Version, now, until)
		if err != nil {
			return err
		}
		fence = op.OperationID
	}
	op, err := e.Store.GetOperation(fence)
	if err != nil {
		return err
	}
	var dispatched store.RetiredDataIntent
	if op.OpType != domain.OpCollectRetiredData || json.Unmarshal([]byte(op.Payload), &dispatched) != nil ||
		dispatched.Volume.VolumeID != volumeID {
		return nil // another volume or another operation holds the VM fence
	}
	binding, err := e.Store.VerifyRetiredDataDispatch(vm, fence)
	if err != nil {
		return err
	}
	file, err := e.checkRetiredDataFile(ctx, vm, binding.Volume, binding.IdentitySHA256, true)
	if err != nil {
		return err
	}
	if !until.IsZero() && !domain.RetirementWindowOpen(until) {
		return retirementDeny("emergency DATA window closed before file dispatch")
	}
	if file.Inode != 0 {
		if err := eraseRetiredFile(file); err != nil {
			return err
		}
	} else if err := syncRetiredFileDirectory(binding.Volume.Path); err != nil {
		return err
	}
	vm.RetiredData[index].Collected = true
	vm.Volumes = slices.DeleteFunc(vm.Volumes, func(v domain.Volume) bool { return v == binding.Volume })
	_, err = e.Store.CompleteRetiredDataGC(vm, fence)
	return err
}

func (e *Executor) checkRetiredDataFile(ctx context.Context, vm domain.VmRecord, volume domain.Volume, hash string, dispatched bool) (retiredFile, error) {
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || p.Ops == nil || e.ImportSource == nil || e.Host == nil || !e.Store.ProjectScoped() {
		return retiredFile{}, retirementDeny("native retired DATA dependency readers required")
	}
	if _, present, err := p.Ops.LookupUUID(vm.Name); err != nil || present {
		return retiredFile{}, retirementDeny("retired VM domain name still in use or unavailable")
	}
	_, err := e.Host.Inspect(vm.Name, vm.LibvirtUUID)
	var pe *policy.Error
	if !errors.As(err, &pe) || pe.Code != domain.CodeNotFound {
		return retiredFile{}, retirementDeny("retired VM domain UUID absence unconfirmed")
	}
	guard, ok := p.Ops.(interface{ CheckSSDDataEraseDependencies() error })
	if !ok {
		return retiredFile{}, retirementDeny("saved-domain dependency reader unavailable")
	}
	if err := guard.CheckSSDDataEraseDependencies(); err != nil {
		return retiredFile{}, err
	}
	root := e.gcRoot()
	if _, err := gcContainPath(root, filepath.Join(root, vm.Name, "data"), volume.Path, true); err != nil {
		return retiredFile{}, err
	}
	if _, err := importvm.CheckRestoreIsolation(ctx, *e.ImportSource, vm.LibvirtUUID, vm.Name, []string{volume.Path}); err != nil {
		return retiredFile{}, err
	}
	file, err := ssdRetiredFile(volume.Path)
	if dispatched && errors.Is(err, os.ErrNotExist) {
		return retiredFile{}, nil
	}
	file.Volume = volume
	if err != nil || retirementHash(file) != hash {
		return retiredFile{}, retirementDeny("retired DATA file differs from the recorded identity")
	}
	return file, nil
}
