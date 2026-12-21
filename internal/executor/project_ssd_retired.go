package executor

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) ScheduleSSDDataErase(ctx context.Context, vmID string, version int, token string) (domain.Operation, int64, error) {
	if err := e.denyIfHostMutate(); err != nil {
		return domain.Operation{}, 0, err
	}
	if prior, err := e.Store.GetOperationByClientToken(token); err == nil {
		intent, err := ssdEraseSchedule(prior)
		if err != nil || prior.VmID != vmID || prior.ExpectedVmVersion == nil || *prior.ExpectedVmVersion != version {
			return domain.Operation{}, 0, retirementDeny("SSD retirement original intent differs")
		}
		return prior, intent.NotBefore, nil
	} else if !isNotFound(err) {
		return domain.Operation{}, 0, err
	}
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return domain.Operation{}, 0, err
	}
	if vm.Version != version || vm.State != domain.VmActive {
		return domain.Operation{}, 0, retirementDeny("SSD retirement requires the accepted running VM version")
	}
	var intent store.SSDDataEraseIntent
	for _, v := range vm.Volumes {
		if v.VolumeID == "data-1" {
			intent.Volume = v
		}
	}
	released, err := e.Store.CheckSSDDataEraseBinding(vm, intent.Volume)
	if err != nil {
		return domain.Operation{}, 0, err
	}
	physical, err := ssdRetiredFile(intent.Volume.Path)
	if err != nil {
		return domain.Operation{}, 0, err
	}
	intent.VMID, intent.UUID, intent.ReleasedGiB = vm.VmID, vm.LibvirtUUID, released
	intent.Device, intent.Inode, intent.Size, intent.Modified = physical.Device, physical.Inode, physical.Size, physical.Modified
	if err := e.observeSSDDataDetached(ctx, vm, intent); err != nil {
		return domain.Operation{}, 0, err
	}
	now := e.Policy.Clock()
	if math.IsNaN(now) || math.IsInf(now, 0) || now <= 0 || now > float64(math.MaxInt64/2) {
		return domain.Operation{}, 0, retirementDeny("protected DATA retention clock unavailable")
	}
	intent.NotBefore = int64(math.Ceil(now)) + int64(domain.DefaultRetirementRetention().DataSeconds)
	op, err := e.Store.BeginSSDDataEraseSchedule(intent, version, token)
	if err != nil {
		return op, 0, err
	}
	recorded, err := ssdEraseSchedule(op)
	return op, recorded.NotBefore, err
}

func ssdEraseSchedule(op domain.Operation) (store.SSDDataEraseIntent, error) {
	var intent store.SSDDataEraseIntent
	if op.OpType != store.OpScheduleSSDDataErase || op.Status != domain.OpSucceeded ||
		json.Unmarshal([]byte(op.Payload), &intent) != nil || op.VmID != intent.VMID ||
		intent.NotBefore <= 0 || intent.Inode == 0 || intent.Size <= 0 || intent.ReleasedGiB <= 0 {
		return intent, retirementDeny("invalid protected DATA retirement schedule")
	}
	return intent, nil
}

func ssdRetiredFile(path string) (retiredFile, error) {
	var identity retiredFile
	if resolved, err := filepath.EvalSymlinks(filepath.Dir(path)); err != nil || resolved != filepath.Dir(path) {
		return identity, retirementDeny("SSD retirement parent is unavailable or aliased")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return identity, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Nlink != 1 {
		return identity, retirementDeny("retired DATA must be an exclusive regular file")
	}
	return retiredFile{Device: uint64(stat.Dev), Inode: stat.Ino, Size: info.Size(), Modified: info.ModTime().UnixNano()}, nil
}

func (e *Executor) observeSSDDataDetached(ctx context.Context, vm domain.VmRecord, intent store.SSDDataEraseIntent) error {
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || p.Ops == nil || e.Host == nil || e.ImportSource == nil || e.ImportSource.PeerXML == nil ||
		e.ImportSource.PeerChain == nil || e.ImportSource.XML == nil {
		return retirementDeny("native owner and peer dependency readers required")
	}
	current, err := e.Host.Inspect(vm.Name, vm.LibvirtUUID)
	expected := "running"
	if vm.State == domain.VmStopped {
		expected = "shutoff"
	}
	if err != nil || current.Name != vm.Name || current.UUID != vm.LibvirtUUID || current.State != expected {
		return retirementDeny("retired DATA owner runtime state differs from the journal")
	}
	if err := p.VerifySecondaryDataStart(vm); err != nil {
		return err
	}
	metadata, ok := p.Ops.(interface{ CheckSSDDataEraseDependencies() error })
	if !ok {
		return retirementDeny("native snapshot and checkpoint readers required")
	}
	if err := metadata.CheckSSDDataEraseDependencies(); err != nil {
		return err
	}
	old := intent.Volume.Path
	ssd := filepath.Join(filepath.Dir(old), "ssd", "home.qcow2")
	if _, err := importvm.CheckRestoreIsolation(ctx, *e.ImportSource, vm.LibvirtUUID, vm.Name, []string{old}); err != nil {
		return err
	}
	// CheckRestoreIsolation excludes the owner. Check both of its XML views,
	// including each attached disk's actual chain, independently here.
	persistent, err := e.ImportSource.XML(vm.LibvirtUUID)
	if err != nil {
		return err
	}
	views, err := e.ImportSource.PeerXML()
	if err != nil {
		return err
	}
	views = append(views, persistent)
	owners := 0
	for _, view := range views {
		id, disks, err := provisioner.ParseDomainDisks(view)
		if err != nil {
			return err
		}
		if id != vm.LibvirtUUID {
			continue
		}
		owners++
		haveSSD := false
		for _, disk := range disks {
			if disk.File == old || disk.Target == "vdc" {
				return retirementDeny("retired DATA still has a libvirt attachment")
			}
			if disk.Target == "vdb" {
				haveSSD = disk.File == ssd && disk.Serial == domain.SecondaryDataSerial
			}
			if disk.Device != "disk" {
				continue
			}
			chain, err := e.ImportSource.PeerChain(ctx, disk.File, "qcow2")
			if err != nil {
				return err
			}
			for _, im := range chain {
				file, err := os.Stat(im.Filename)
				if err != nil {
					return err
				}
				stat, ok := file.Sys().(*syscall.Stat_t)
				if !ok || im.Filename == old || uint64(stat.Dev) == intent.Device && stat.Ino == intent.Inode {
					return retirementDeny("retired DATA remains in an owner backing chain")
				}
			}
		}
		if !haveSSD {
			return retirementDeny("promoted SSD attachment differs")
		}
	}
	if owners < 2 {
		return retirementDeny("owner XML inventory incomplete")
	}
	vms, err := e.Store.ListVMs()
	if err != nil {
		return err
	}
	for _, owner := range vms {
		for _, volume := range owner.Volumes {
			if volume.Path == old && (owner.VmID != vm.VmID || volume != intent.Volume) {
				return retirementDeny("retired DATA path is still reserved")
			}
		}
	}
	return nil
}

// CollectSSDDataErase runs only from the project owner's existing GC.
func (e *Executor) CollectSSDDataErase(ctx context.Context, schedule domain.Operation) error {
	intent, err := ssdEraseSchedule(schedule)
	if err != nil {
		return err
	}
	now := e.Policy.Clock()
	if math.IsNaN(now) || math.IsInf(now, 0) || now < float64(intent.NotBefore) {
		return nil
	}
	if err := e.denyIfHostMutate(); err != nil {
		return err
	}
	if e.LockNativeGC == nil {
		return retirementDeny("native GC exclusion required for protected DATA")
	}
	unlock, err := e.lockGC()
	if err != nil {
		return err
	}
	defer unlock()
	token := "ssd-data-erase/" + schedule.OperationID
	op, lookup := e.Store.GetOperationByClientToken(token)
	if lookup == nil && op.Status == domain.OpSucceeded {
		return nil
	}
	if lookup != nil && !isNotFound(lookup) {
		return lookup
	}
	vm, err := e.Store.GetVM(intent.VMID)
	if err != nil {
		return err
	}
	released, err := e.Store.CheckSSDDataEraseBinding(vm, intent.Volume)
	if err != nil || released != intent.ReleasedGiB || vm.LibvirtUUID != intent.UUID {
		return retirementDeny("scheduled SSD retirement owner or capacity changed")
	}
	if err := e.observeSSDDataDetached(ctx, vm, intent); err != nil {
		return err
	}
	current, err := ssdRetiredFile(intent.Volume.Path)
	absent := errors.Is(err, os.ErrNotExist)
	if absent && (lookup != nil || op.Stage != store.SSDDataEraseDispatched) {
		return retirementDeny("retired DATA disappeared before recorded erase dispatch")
	}
	if !absent && (err != nil || current.Device != intent.Device || current.Inode != intent.Inode ||
		current.Size != intent.Size || current.Modified != intent.Modified) {
		return retirementDeny("scheduled DATA inode or contents changed")
	}
	if lookup != nil {
		op, err = e.Store.BeginSSDDataEraseDispatch(schedule, token, vm.Version)
		if err != nil {
			return err
		}
	}
	if op.OpType != store.OpEraseSSDData || op.VmID != vm.VmID || op.Payload != schedule.Payload ||
		op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version {
		return retirementDeny("SSD erase original operation or VM version changed")
	}
	fence, err := e.Store.FencingOpID(vm.VmID)
	if err != nil || fence != op.OperationID || op.Status != domain.OpRunning || op.Stage != store.SSDDataEraseDispatched {
		return retirementDeny("SSD erase fence unavailable")
	}
	if err := e.observeSSDDataDetached(ctx, vm, intent); err != nil {
		return err
	}
	if err := eraseScheduledSSDData(intent); err != nil {
		return err
	}
	for n, v := range vm.Volumes {
		if v == intent.Volume {
			vm.Volumes = append(vm.Volumes[:n], vm.Volumes[n+1:]...)
			break
		}
	}
	_, err = e.Store.CompleteSSDDataErase(vm, vm.Version, op.OperationID)
	return err
}

func eraseScheduledSSDData(intent store.SSDDataEraseIntent) error {
	return eraseRetiredFile(retiredFile{Volume: intent.Volume, Device: intent.Device, Inode: intent.Inode, Size: intent.Size, Modified: intent.Modified})
}

func syncRetiredFileDirectory(path string) error {
	fd, err := syscall.Open(filepath.Dir(path), syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	bound := filepath.Join("/proc/self/fd", strconv.Itoa(fd), filepath.Base(path))
	if _, err := os.Lstat(bound); !errors.Is(err, os.ErrNotExist) {
		return retirementDeny("retired DATA absence changed before completion")
	}
	return syscall.Fsync(fd)
}

func eraseRetiredFile(intent retiredFile) error {
	path := intent.Volume.Path
	fd, err := syscall.Open(filepath.Dir(path), syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_RDONLY, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), filepath.Dir(path))
	defer dir.Close()
	bound := filepath.Join("/proc/self/fd", strconv.Itoa(fd), filepath.Base(path))
	info, err := os.Lstat(bound)
	if !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || stat.Nlink != 1 || uint64(stat.Dev) != intent.Device ||
			stat.Ino != intent.Inode || info.Size() != intent.Size || info.ModTime().UnixNano() != intent.Modified {
			return retirementDeny("retired DATA changed before unlink")
		}
		if err := syscall.Unlinkat(fd, filepath.Base(path)); err != nil {
			return err
		}
	}
	return dir.Sync()
}
