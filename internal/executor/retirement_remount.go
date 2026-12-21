//go:build clavirt_break_glass

package executor

import (
	"context"
	"slices"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

// ResumeRemountedRetiredGC is available only to the one-shot owner daemon. The
// legacy seal is verified separately. The OS deadline and normal erase guards apply.
func (e *Executor) ResumeRemountedRetiredGC(ctx context.Context, vmID string, version int, proof store.RetirementRemount, approvalID string, until time.Time) (domain.Operation, error) {
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	if !proof.Valid() || e.LockNativeGC == nil {
		return domain.Operation{}, retirementDeny("native exclusion and exact ZFS remount proof required")
	}
	unlock, err := e.lockGC()
	if err != nil {
		return domain.Operation{}, err
	}
	defer unlock()
	op, err := e.Store.GetOperation(proof.OriginalGCID)
	if err != nil {
		return op, err
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return op, err
	}
	if vm.Version != version || !vm.RetainDataRetirement || e.isLive(op.OperationID) ||
		op.VmID != vmID || op.OpType != domain.OpGC || op.Status != domain.OpFailed {
		return op, retirementDeny("original failed GC and quarantined VM version required")
	}
	if err := e.Policy.AssertCanGC(vm); err != nil {
		return op, err
	}
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok {
		return op, retirementDeny("native retirement storage reader unavailable")
	}
	reader, ok := p.Ops.(interface {
		ReadRetirementStorageIdentity(domain.Volume) (domain.HostShutdownFileIdentity, error)
	})
	if !ok {
		return op, retirementDeny("native retirement storage reader unavailable")
	}
	inventory, data, err := e.readRetirementInventory(vm)
	if err != nil {
		return op, err
	}
	for _, f := range inventory.Files {
		if err := ctx.Err(); err != nil {
			return op, err
		}
		id, err := reader.ReadRetirementStorageIdentity(f.Volume)
		if err != nil {
			return op, err
		}
		if id.VolumeID != f.Volume.VolumeID || id.Path != f.Volume.Path ||
			id.Device != f.Device || id.Inode != f.Inode || id.ZFSPoolGUID != proof.PoolGUID || id.ZFSDatasetGUID != proof.DatasetGUID {
			return op, retirementDeny("live ZFS pool, dataset or file identity differs")
		}
	}
	rebound, err := verifyRetirementRemount(vm, inventory, data, proof)
	if err != nil {
		return op, err
	}
	plan, err := e.assertGCPreflight(rebound)
	if err != nil {
		return op, err
	}
	if ctx.Err() != nil || !domain.RetirementWindowOpen(until) {
		return op, retirementDeny("GC remount approval window closed")
	}
	op, err = e.Store.ClaimRemountedRetiredGC(vm, rebound, op, proof, approvalID)
	if err != nil {
		return op, err
	}
	return e.executeClaimedGC(rebound, op, plan, until)
}

func verifyRetirementRemount(vm domain.VmRecord, inventory retirementInventory, data []retiredFile, proof store.RetirementRemount) (domain.VmRecord, error) {
	if !proof.Valid() || len(inventory.Files) == 0 {
		return vm, retirementDeny("exact ZFS remount proof and retirement inventory required")
	}
	legacy := inventory
	legacy.Files = slices.Clone(inventory.Files)
	for i, file := range legacy.Files {
		if file.Device != proof.CurrentDevice {
			return vm, retirementDeny("retirement files span unexpected devices")
		}
		legacy.Files[i].Device = proof.OriginalDevice
	}
	legacyData := slices.Clone(data)
	for i := range legacyData {
		legacyData[i].Device = proof.OriginalDevice
	}
	full, retained := retirementHash(legacy), retirementHash(legacyData)
	if full != vm.RetainDataInventorySHA256 || retained != vm.RetainedDataSHA256 {
		return vm, retirementDeny("original retirement seals do not match a device-only change")
	}
	next := vm
	next.RetainDataInventorySHA256, next.RetainedDataSHA256 = retirementHash(inventory), retirementHash(data)
	next.RetiredData = slices.Clone(vm.RetiredData)
	for i, old := range vm.RetiredData {
		index := slices.IndexFunc(legacyData, func(file retiredFile) bool { return file.Volume.VolumeID == old.VolumeID })
		if old.Collected || index < 0 || legacyData[index].Volume.Kind != "data" || old.IdentitySHA256 != retirementHash(legacyData[index]) {
			return vm, retirementDeny("original per-volume DATA seal differs")
		}
		next.RetiredData[i].IdentitySHA256 = retirementHash(data[index])
	}
	return next, nil
}
