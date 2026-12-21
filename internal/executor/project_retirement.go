package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

func retirementDeny(message string) error {
	return &policy.Error{Code: domain.CodeOwnership, Message: message}
}

// ProtectLegacyData verifies the native disk and commits protection in the
// existing project journal. It leaves files, XML and the stopped VM in place.
func (e *Executor) ProtectLegacyData(ctx context.Context, vmID, volumeID string, version int, token string) (domain.Operation, error) {
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	if !e.Store.ProjectScoped() {
		return domain.Operation{}, retirementDeny("DATA protection requires project authority")
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	payload := protectionIntent(volumeID, version)
	op, reused, err := e.Store.CreateOperation(domain.OpProtectData, vmID, "protect_data", token, payload, &version)
	if err != nil {
		return op, err
	}
	if reused && op.Status != domain.OpPending {
		return idempotentReplay(op, "protect DATA")
	}
	if vm.Version != version {
		return e.refuseRetirement(op, &policy.Error{Code: domain.CodeOCC, Message: "DATA protection VM version differs"})
	}
	_, unlock, err := e.lockProjectPower(ctx, vm, nil)
	if err != nil {
		return e.refuseRetirement(op, err)
	}
	defer unlock()
	next, err := policy.ProtectLegacyData(vm, volumeID)
	if err != nil {
		return e.refuseRetirement(op, err)
	}
	if _, _, err = e.retirementInventory(next); err != nil {
		return e.refuseRetirement(op, err)
	}
	return e.completeProjectRetirement(next, op, version)
}

// Retire records a cold VM quarantine. This operation never changes the libvirt
// definition, attaches/detaches a disk, or unprotects a volume.
func (e *Executor) Retire(vmID string, expectedVersion int, clientToken string, retention domain.RetirementRetention, contract ...string) (domain.Operation, error) {
	if len(contract) != 0 {
		retention.DataSeconds = domain.RetiredDataRetentionSeconds
	}
	if !retention.Valid() {
		return domain.Operation{}, retirementDeny("invalid project retirement retention")
	}
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	if !e.Store.ProjectScoped() {
		return domain.Operation{}, retirementDeny("VM retirement requires project authority")
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	payload, err := retirementIntentPayload(expectedVersion, contract)
	if err != nil {
		return domain.Operation{}, err
	}
	op, reused, err := e.Store.CreateOperation(domain.OpRetire, vmID, "retire", clientToken, payload, &expectedVersion)
	if err != nil {
		return op, err
	}
	if reused && (op.Status != domain.OpPending || vm.Version != expectedVersion) {
		return idempotentReplay(op, "retire")
	}
	if err := policy.AssertRetirementSource(vm); err != nil {
		return e.refuseRetirement(op, err)
	}
	collectData := len(contract) == 1 && vm.State == domain.VmStopped
	if vm.State == domain.VmQuarantined {
		retention = domain.DefaultRetirementRetention()
	} else if collectData {
		retention, err = e.Store.ProjectRetirementRetention(vm, retention)
		if err != nil {
			return e.refuseRetirement(op, err)
		}
	}
	vm.RetirementRetention = &retention
	return e.changeRetirement(vm, op, expectedVersion, true, collectData)
}

func (e *Executor) changeRetirement(vm domain.VmRecord, op domain.Operation, expectedVersion int, retire bool, collect ...bool) (domain.Operation, error) {
	ctx := context.Background()
	subnet, unlock, err := e.lockProjectPower(ctx, vm, nil)
	if err != nil {
		return e.refuseRetirement(op, err)
	}
	defer unlock()
	if subnet != nil {
		if err := e.Store.CheckProjectNetworkIdle(); err != nil {
			return e.refuseRetirement(op, err)
		}
		observe := func() error { return subnet.ObserveProjectPower(ctx, vm, false) }
		if parked, ok := subnet.(interface {
			ObserveProjectRetirement(context.Context, domain.VmRecord) error
		}); retire && ok {
			observe = func() error { return parked.ObserveProjectRetirement(ctx, vm) }
		}
		if err := observe(); err != nil {
			return e.refuseRetirement(op, err)
		}
	}
	full, data, err := e.retirementInventory(vm)
	if err != nil {
		return e.refuseRetirement(op, err)
	}
	if !retire && (full != vm.RetainDataInventorySHA256 || data != vm.RetainedDataSHA256) {
		return e.refuseRetirement(op, retirementDeny("retired VM inventory changed"))
	}
	now := e.Policy.Clock()
	if math.IsNaN(now) || math.IsInf(now, 0) || now <= 0 {
		return e.refuseRetirement(op, retirementDeny("retirement clock unavailable"))
	}
	retention := vm.EffectiveRetirementRetention()
	if !retire && (!retention.Valid() || vm.QuarantineStartedAt == nil ||
		!(now >= *vm.QuarantineStartedAt && now-*vm.QuarantineStartedAt < float64(retention.OSSeconds))) {
		return e.refuseRetirement(op, retirementDeny("protected restoration period expired"))
	}
	if retire {
		if vm.State == domain.VmQuarantined {
			if now < *vm.QuarantineStartedAt {
				return e.refuseRetirement(op, retirementDeny("legacy quarantine timestamp is in the future"))
			}
		} else {
			vm.QuarantineStartedAt = &now
		}
		vm.State = domain.VmQuarantined
		vm.ReservedName, vm.ReservedIP = vm.Name, vm.IP
		vm.RetainDataRetirement = true
		vm.RetainDataRetirementVersion = expectedVersion
		vm.RetainDataInventorySHA256, vm.RetainedDataSHA256 = full, data
		if len(collect) == 1 && collect[0] {
			_, retained, err := e.retiredFiles(vm, false)
			if err != nil || retirementHash(retained) != data {
				return e.refuseRetirement(op, retirementDeny("retired DATA inventory changed"))
			}
			for _, file := range retained {
				if file.Volume.Kind == "data" {
					vm.RetiredData = append(vm.RetiredData, domain.RetiredData{
						VolumeID: file.Volume.VolumeID, IdentitySHA256: retirementHash(file),
						NotBefore: math.Ceil(now) + domain.RetiredDataRetentionSeconds,
					})
				}
			}
		}
	} else {
		vm.State = domain.VmStopped
		vm.QuarantineStartedAt = nil
		vm.RetirementRetention = nil
		vm.RetiredData = nil
		vm.ReservedName, vm.ReservedIP = "", ""
		vm.RetainDataRetirement = false
		vm.RetainDataRetirementVersion = 0
		vm.RetainDataInventorySHA256, vm.RetainedDataSHA256 = "", ""
	}
	return e.completeProjectRetirement(vm, op, expectedVersion)
}

func (e *Executor) completeProjectRetirement(vm domain.VmRecord, op domain.Operation, expectedVersion int) (domain.Operation, error) {
	_, completed, err := e.Store.CompleteProjectRetirement(vm, expectedVersion, op.OperationID)
	if err == nil {
		return completed, nil
	}
	// Never overwrite a committed outcome. Only known precondition failures
	// become terminal. A lost SQL result requires readback of the same intent.
	prior, readErr := e.Store.GetOperation(op.OperationID)
	if readErr == nil && prior.Status == domain.OpSucceeded {
		return prior, nil
	}
	var pe *policy.Error
	if readErr == nil && prior.Status == domain.OpPending && errors.As(err, &pe) {
		return e.refuseRetirement(prior, err)
	}
	return op, err
}

func (e *Executor) refuseRetirement(op domain.Operation, cause error) (domain.Operation, error) {
	code := domain.CodeUnknownState
	var pe *policy.Error
	if errors.As(cause, &pe) {
		code = pe.Code
	}
	stage := "retirement_precondition"
	if op.OpType == domain.OpProtectData {
		stage = "protect_data_precondition"
	}
	result, err := e.Store.TransitionOperation(op.OperationID, store.OpTransition{ExpectStatus: domain.OpPending, Status: domain.OpFailed, Stage: stage, ErrCode: string(code), ErrMsg: cause.Error()})
	if err == nil {
		return result, cause
	}
	prior, readErr := e.Store.GetOperation(op.OperationID)
	if readErr == nil && prior.Status == domain.OpSucceeded {
		return prior, nil
	}
	return op, err
}

type retiredFile struct {
	Volume         domain.Volume
	Device, Inode  uint64
	Size, Modified int64
}

// Native VM volumes have fixed generation and DATA directories. Require every
// recorded file and reject hardlinks, symlinks, unowned/protected OS files and
// duplicated identities before granting capacity or erasing any OS file.
func (e *Executor) retiredFiles(vm domain.VmRecord, afterGC bool) ([]retiredFile, []retiredFile, error) {
	root := e.gcRoot()
	if !filepath.IsAbs(root) || vm.Name == "" || filepath.Base(vm.Name) != vm.Name || vm.VmID == "" {
		return nil, nil, retirementDeny("retirement requires a bound project VM")
	}
	if err := policy.AssertRetirementData(vm); err != nil {
		return nil, nil, err
	}
	vmRoot := filepath.Join(root, vm.Name)
	var all, data []retiredFile
	seen := map[string]bool{}
	for _, v := range vm.Volumes {
		if v.VolumeID == "" || seen[v.VolumeID] || filepath.Clean(v.Path) != v.Path || !filepath.IsAbs(v.Path) {
			return nil, nil, retirementDeny("invalid retirement volume identity")
		}
		seen[v.VolumeID] = true
		retained := policy.IsRetirementData(v.Kind)
		dir := filepath.Join(vmRoot, "generations")
		if retained {
			dir = filepath.Join(vmRoot, "data")
		}
		if v.Kind == "base" {
			dir = filepath.Join(root, "base")
		}
		if _, err := gcContainPath(root, dir, v.Path, true); err != nil {
			return nil, nil, err
		}
		if v.Kind != "base" && (v.OwnerVmID != vm.VmID || retained != v.DataProtected) {
			return nil, nil, retirementDeny("volume owner or protection differs")
		}
		if !retained && policy.GCVolumeKindClass(v.Kind) == "unknown" {
			return nil, nil, retirementDeny("unsupported retirement volume kind")
		}
		st, err := os.Lstat(v.Path)
		if afterGC && policy.GCVolumeKindClass(v.Kind) == "erase" {
			if !os.IsNotExist(err) {
				return nil, nil, retirementDeny("OS deletion was not confirmed")
			}
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		native, ok := st.Sys().(*syscall.Stat_t)
		if !ok || !st.Mode().IsRegular() || native.Nlink != 1 {
			return nil, nil, retirementDeny("volume is not an exclusive regular file")
		}
		record := retiredFile{v, uint64(native.Dev), native.Ino, st.Size(), st.ModTime().UnixNano()}
		all = append(all, record)
		if retained || v.Kind == "base" {
			data = append(data, record)
		}
	}
	return all, data, nil
}

func retirementHash(value any) string {
	// Only our concrete strings, integers, volumes and slices are encoded.
	b, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type retirementInventory struct {
	XML   string
	Files []retiredFile
}

func (e *Executor) retirementInventory(vm domain.VmRecord) (string, string, error) {
	inventory, data, err := e.readRetirementInventory(vm)
	if err != nil {
		return "", "", err
	}
	return retirementHash(inventory), retirementHash(data), nil
}

func (e *Executor) readRetirementInventory(vm domain.VmRecord) (retirementInventory, []retiredFile, error) {
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || !e.Store.ProjectScoped() || e.Host == nil || e.ImportSource == nil || e.ImportSource.XML == nil || e.ImportSource.ImageInfo == nil || p.Ops == nil ||
		vm.ImportedInventory != nil || len(vm.RetainedImportInventories) > 0 || vm.LibvirtUUID == "" || (vm.LibvirtName != "" && vm.LibvirtName != vm.Name) {
		return retirementInventory{}, nil, retirementDeny("native project VM and ownership readers required")
	}
	cold := vm
	// volumeCold verifies libvirt state by UUID; a quarantined VM is off.
	cold.State = domain.VmStopped
	if err := e.volumeCold(cold); err != nil {
		return retirementInventory{}, nil, err
	}
	boot, ok := p.Ops.(interface{ ColdMigrateSourceBootGuard(string) error })
	if !ok {
		return retirementInventory{}, nil, retirementDeny("persistent boot guard unavailable")
	}
	if err := boot.ColdMigrateSourceBootGuard(vm.LibvirtUUID); err != nil {
		return retirementInventory{}, nil, err
	}
	all, data, err := e.retiredFiles(vm, false)
	if err != nil {
		return retirementInventory{}, nil, err
	}
	xml, err := e.ImportSource.XML(vm.LibvirtUUID)
	if err != nil {
		return retirementInventory{}, nil, err
	}
	uuid, disks, err := provisioner.ParseDomainDisks(xml)
	if err != nil || uuid != vm.LibvirtUUID {
		return retirementInventory{}, nil, retirementDeny("persistent disk identity differs")
	}
	files := map[string]string{}
	var paths []string
	for _, record := range all {
		v := record.Volume
		if _, used := files[v.Path]; used {
			return retirementInventory{}, nil, retirementDeny("duplicate volume path")
		}
		files[v.Path] = v.Kind
		if policy.IsRetirementData(v.Kind) {
			im, err := e.ImportSource.ImageInfo(context.Background(), v.Path, "qcow2")
			if err != nil || im.Filename != v.Path || im.Format != "qcow2" || im.BackingFilename != "" || im.BackingFormat != "" || im.VirtualSize <= 0 {
				return retirementInventory{}, nil, retirementDeny("protected DATA is not a self-contained native disk")
			}
		}
		if v.Kind != "base" {
			paths = append(paths, v.Path)
		}
	}
	haveOS, haveData := false, false
	for _, d := range disks {
		kind := files[d.File]
		if d.Type != "file" || d.File == "" || !(d.Target == "vda" && d.Device == "disk" && kind == "generation" ||
			d.Target == "vdb" && d.Device == "disk" && kind == "data" || d.Device == "cdrom" && kind == "seed") {
			return retirementInventory{}, nil, retirementDeny("domain attachment differs from native ownership")
		}
		if d.Target == "vda" {
			haveOS = true
		}
		if d.Target == "vdb" {
			haveData = true
		}
	}
	if !haveOS {
		return retirementInventory{}, nil, retirementDeny("native OS disk missing")
	}
	if vm.DataProtected && !haveData {
		return retirementInventory{}, nil, retirementDeny("protected DATA attachment missing")
	}
	if _, err := importvm.CheckRestoreIsolation(context.Background(), *e.ImportSource, vm.LibvirtUUID, vm.Name, paths); err != nil {
		return retirementInventory{}, nil, err
	}
	return retirementInventory{xml, all}, data, nil
}

func (e *Executor) verifyRetirementInventory(vm domain.VmRecord) error {
	full, data, err := e.retirementInventory(vm)
	if err != nil {
		return err
	}
	if full != vm.RetainDataInventorySHA256 || data != vm.RetainedDataSHA256 {
		return retirementDeny("retained inventory changed since retirement")
	}
	return nil
}

func (e *Executor) verifyRetirementGCOutcome(vm domain.VmRecord) error {
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || !e.Store.ProjectScoped() || p.Ops == nil || e.Host == nil {
		return retirementDeny("native project GC readers required")
	}
	if _, present, err := p.Ops.LookupUUID(vm.Name); err != nil || present {
		return retirementDeny("domain name removal unconfirmed")
	}
	_, err := e.Host.Inspect(vm.Name, vm.LibvirtUUID)
	var pe *policy.Error
	if !errors.As(err, &pe) || pe.Code != domain.CodeNotFound {
		return retirementDeny("domain UUID removal unconfirmed")
	}
	_, data, err := e.retiredFiles(vm, true)
	if err != nil {
		return err
	}
	if retirementHash(data) != vm.RetainedDataSHA256 {
		return retirementDeny("DATA identity changed during GC")
	}
	return nil
}

func (e *Executor) lockGC() (func(), error) {
	if e.LockNativeGC == nil {
		return func() {}, nil
	}
	return e.LockNativeGC()
}

// ResumeRetiredGC resumes the original operation after proving that its
// pre-retirement domain and file inventory are intact under the host GC lock.
func (e *Executor) ResumeRetiredGC(vmID, opID string, expectedVersion int) (domain.Operation, error) {
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	unlock, err := e.lockGC()
	if err != nil {
		return domain.Operation{}, err
	}
	defer unlock()
	op, err := e.Store.GetOperation(opID)
	if err != nil {
		return op, err
	}
	if !e.Store.ProjectScoped() || op.OpType != domain.OpGC || op.VmID != vmID ||
		op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != expectedVersion {
		return op, retirementDeny("original project GC identity required")
	}
	if op.Status == domain.OpSucceeded {
		return op, nil
	}
	if op.Status != domain.OpFailed && op.Status != domain.OpBlocked {
		return op, retirementDeny("GC is still active or outside recovery")
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return op, err
	}
	if vm.Version != expectedVersion || !vm.RetainDataRetirement || e.isLive(opID) {
		return op, retirementDeny("original quarantined VM version required")
	}
	if err = e.Policy.AssertCanGC(vm); err != nil {
		return op, err
	}
	if err = e.verifyRetirementInventory(vm); err != nil {
		return op, err
	}
	plan, err := e.assertGCPreflight(vm)
	if err != nil {
		return op, err
	}
	if op, err = e.Store.ClaimRetiredGCRecovery(vm, op); err != nil {
		return op, err
	}
	return e.executeClaimedGC(vm, op, plan, time.Time{})
}

// ReconcileRetiredGC performs only observations, then commits an already
// completed GC against its original fence. Partial host outcomes remain fenced.
func (e *Executor) ReconcileRetiredGC(vmID, opID string) (domain.Operation, error) {
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	unlock, err := e.lockGC()
	if err != nil {
		return domain.Operation{}, err
	}
	defer unlock()
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	op, err := e.Store.GetOperation(opID)
	if err != nil {
		return op, err
	}
	fence, err := e.Store.FencingOpID(vmID)
	if err != nil {
		return op, err
	}
	if e.isLive(opID) || !vm.RetainDataRetirement || !e.Store.ProjectScoped() || fence != opID || op.OpType != domain.OpGC || op.VmID != vmID ||
		op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
		return op, retirementDeny("original retired GC fence and identity required")
	}
	if err := e.Policy.AssertCanGC(vm); err != nil {
		return op, err
	}
	if err := e.verifyRetirementGCOutcome(vm); err != nil {
		return op, err
	}
	vm.State = domain.VmDestroyed
	vm.Volumes = policy.GCRetainVolumes(vm.Volumes)
	_, op, err = e.Store.CompleteObservedRetiredGC(vm, vm.Version, opID)
	return op, err
}
