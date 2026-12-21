package provisioner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const ColdDataProfile = "cold-owned-qcow2-v1"

type VolumeRequest struct {
	VMID     string `json:"vm_id"`
	Version  int    `json:"expected_version"`
	VolumeID string `json:"volume_id"`
	Action   string `json:"action"`
	SizeGB   int    `json:"size_gb,omitempty"`
	Token    string `json:"client_token"`
	Target   string `json:"target,omitempty"`
	Serial   string `json:"serial,omitempty"`
}

type VolumePlan struct {
	Request          VolumeRequest   `json:"request"`
	VM               domain.VmRecord `json:"vm"`
	Source           domain.Volume   `json:"source"`
	SourceSHA        string          `json:"source_sha256"`
	SourceDevice     uint64          `json:"source_device"`
	SourceInode      uint64          `json:"source_inode"`
	SourceSize       int64           `json:"source_size,omitempty"`
	SourceMTime      int64           `json:"source_mtime,omitempty"`
	VirtualBytes     uint64          `json:"virtual_bytes"`
	TargetBytes      uint64          `json:"target_bytes"`
	TargetPath       string          `json:"target_path,omitempty"`
	OutputID         string          `json:"output_id,omitempty"`
	BeforeXML        string          `json:"before_xml"`
	BeforeData       string          `json:"before_data"`
	AfterData        string          `json:"after_data"`
	OutsideSHA       string          `json:"outside_sha256"`
	PromotionOutside string          `json:"promotion_outside_sha256,omitempty"`
	PromotionSerial  string          `json:"promotion_serial,omitempty"`
	NewXML           string          `json:"new_xml"`
	LockPath         string          `json:"lock_path"`
}

func (r VolumeRequest) DataTarget() string {
	if r.Action == "promote" || r.Action == domain.SecondaryDataCreate {
		return "vdc"
	}
	if r.Target == "" {
		return "vdb"
	}
	return r.Target
}

func ValidateVolumeRequest(r VolumeRequest) error {
	if validateSafeID("vm_id", r.VMID) != nil || r.Version < 1 || r.Token == "" || len(r.Token) > 256 || validateSafeID("volume_id", r.VolumeID) != nil {
		return denyUsage("volume VM/version/id/token required", nil)
	}
	if r.Target != "" && (r.Target != "vdc" || (r.Action != "attach" && r.Action != "detach")) {
		return denyUsage("only a cold attach or detach may select the secondary DATA target vdc", nil)
	}
	if r.Serial != "" && (r.Action != "attach" || r.Target != "vdc" ||
		len(r.Serial) > 20 || validateSafeID("volume serial", r.Serial) != nil) {
		return denyUsage("secondary DATA serial must contain at most 20 safe characters", nil)
	}
	switch r.Action {
	case "attach", "detach", "promote", "snapshot", "restore":
		if r.SizeGB != 0 {
			return denyUsage("size_gb only applies to resize", nil)
		}
	case "resize", domain.SecondaryDataCreate:
		if _, err := overlaySizeBytes(r.SizeGB); err != nil {
			return err
		}
	default:
		return denyUsage("unsupported volume action; DATA deletion is not supported", nil)
	}
	return nil
}

func (p *LibvirtDisposable) volumeFile(vm domain.VmRecord, path string) (string, error) {
	if validateSafeID("name", vm.Name) != nil || validateUUID(vm.LibvirtUUID) != nil {
		return "", denyUsage("invalid volume owner identity", nil)
	}
	if p.ProjectSecondaryData != nil && path == p.secondaryDataPath(vm) {
		if err := p.verifySecondaryMount(vm); err != nil {
			return "", err
		}
		return p.containPath(path)
	}
	base := filepath.Dir(p.dataPath(vm.Name, "data")) // never CAS/generation.
	if filepath.Dir(path) != base || filepath.Ext(path) != ".qcow2" || validateSafeID("volume_file", strings.TrimSuffix(filepath.Base(path), ".qcow2")) != nil {
		return "", denyOwnership("volume must be directly under owner's DATA directory", nil)
	}
	return p.containPath(path)
}

func (p *LibvirtDisposable) PlanVolume(vm domain.VmRecord, r VolumeRequest) (VolumePlan, error) {
	p.defaults()
	out := VolumePlan{Request: r, VM: vm}
	if err := ValidateVolumeRequest(r); err != nil {
		return out, err
	}
	if vm.VmID != r.VMID || vm.Version != r.Version || vm.State != domain.VmStopped || len(vm.ImportedInventory) != 0 {
		return out, denyUsage("cold DATA profile requires a stopped native-owned VM and current version", nil)
	}
	createsVolume := r.Action == "snapshot" || r.Action == "restore" || r.Action == "resize" || r.Action == domain.SecondaryDataCreate
	if len(vm.Volumes) > 256 || (createsVolume && len(vm.Volumes) == 256) {
		return out, denyUsage("cold DATA profile volume inventory bound reached", nil)
	}
	if err := p.AssertColdVolume(vm.Name, vm.LibvirtUUID); err != nil {
		return out, err
	}
	found := false
	for _, v := range vm.Volumes {
		if v.VolumeID == r.VolumeID {
			if found {
				return out, denyOwnership("duplicate volume ID", nil)
			}
			out.Source = v
			found = true
		}
	}
	if !found || out.Source.OwnerVmID != vm.VmID || !out.Source.DataProtected {
		return out, denyOwnership("protected DATA ownership required", nil)
	}
	if (r.Action == "restore" && out.Source.Kind != "data_snapshot") || (r.Action != "restore" && out.Source.Kind != "data") {
		return out, denyUsage("action does not match DATA/snapshot kind", nil)
	}
	path, err := p.volumeFile(vm, out.Source.Path)
	if err != nil {
		return out, err
	}
	out.Source.Path = path
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return out, denyOwnership("DATA must be a regular file", nil)
	}
	identity, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return out, denyOwnership("DATA file identity unavailable", nil)
	}
	out.SourceDevice, out.SourceInode = uint64(identity.Dev), identity.Ino
	secondaryChange := r.Action == domain.SecondaryDataCreate ||
		(r.Action == "promote" && p.ProjectSecondaryData != nil)
	if secondaryChange {
		out.SourceSize, out.SourceMTime = st.Size(), st.ModTime().UnixNano()
	} else {
		out.SourceSHA, err = fileSHA256(path)
		if err != nil {
			return out, err
		}
	}
	if r.Action == "restore" && (out.Source.SHA256 == "" || out.Source.SHA256 != out.SourceSHA) {
		return out, denyOwnership("snapshot SHA-256 mismatch", nil)
	}
	out.VirtualBytes, err = p.qemuVirtualSize(path)
	if err != nil {
		return out, err
	}
	out.TargetBytes = out.VirtualBytes
	if p.Ops == nil {
		return out, denyUsage("native DomainOps required", nil)
	}
	raw, ok, err := p.Ops.GetXML(vm.Name)
	if err != nil {
		return out, err
	}
	if !ok {
		return out, denyOwnership("domain missing", nil)
	}
	if len(raw) > 2<<20 {
		return out, denyUsage("domain XML exceeds cold DATA profile bound", nil)
	}
	view, err := inspectVolumeXML(raw, r.DataTarget())
	if err != nil {
		return out, err
	}
	if view.UUID != vm.LibvirtUUID || view.Name != vm.Name {
		return out, denyOwnership("volume domain identity mismatch", nil)
	}
	sourceTarget, resourceView := r.DataTarget(), view
	if r.Action == domain.SecondaryDataCreate {
		sourceTarget = "vdb"
		resourceView, err = inspectVolumeXML(raw, sourceTarget)
		if err != nil || resourceView.DataPath != path {
			return out, denyOwnership("original primary DATA is not attached", nil)
		}
	}
	for _, other := range resourceView.OtherPaths {
		file, err := os.Stat(other)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return out, err
		}
		if os.SameFile(st, file) {
			return out, denyOwnership("DATA aliases another domain resource", nil)
		}
	}
	_, disks, err := ParseDomainDisks(raw)
	if err != nil {
		return out, err
	}
	for _, disk := range disks {
		serial := r.Serial
		if r.Action == domain.SecondaryDataCreate {
			serial = domain.SecondaryDataSerial
		}
		if serial != "" && disk.Target != r.DataTarget() && disk.Serial == serial {
			return out, denyOwnership("DATA serial is already attached to another slot", nil)
		}
		if disk.File == "" {
			return out, denyUsage("cold DATA profile only supports local file disks", nil)
		}
		if disk.Target != sourceTarget || disk.File != path {
			other, err := os.Stat(disk.File)
			if err != nil {
				return out, err
			}
			if os.SameFile(st, other) {
				return out, denyOwnership("DATA aliases another domain disk", nil)
			}
		}
	}
	out.BeforeXML, out.NewXML, out.BeforeData, out.AfterData, out.OutsideSHA = raw, raw, view.DataPath, view.DataPath, view.OutsideSHA
	switch r.Action {
	case "attach":
		if view.DataPath != "" {
			return out, denyUsage("DATA slot already occupied; detach explicitly first", nil)
		}
		out.AfterData = path
		out.NewXML = editVolumeXML(raw, view, path, r.DataTarget(), r.Serial)
	case "detach":
		if view.DataPath != path {
			return out, denyOwnership("DATA target does not reference selected volume", nil)
		}
		out.AfterData = ""
		out.NewXML = editVolumeXML(raw, view, "", r.DataTarget(), "")
	case domain.SecondaryDataCreate:
		pin := p.ProjectSecondaryData
		if pin == nil || !pin.Matches(vm) || r.SizeGB != pin.SizeGB ||
			r.VolumeID != "data-1" || view.DataPath != "" {
			return out, denyOwnership("secondary DATA source, size or free slot differs", nil)
		}
		out.TargetBytes, err = overlaySizeBytes(r.SizeGB)
		if err != nil {
			return out, err
		}
		if err := p.checkSecondarySpace(vm, out.TargetBytes); err != nil {
			return out, err
		}
		out.TargetPath, out.OutputID = p.secondaryDataPath(vm), domain.SecondaryDataID
		if _, err := os.Lstat(out.TargetPath); !os.IsNotExist(err) {
			return out, denyOwnership("secondary DATA destination not empty", nil)
		}
		out.AfterData = out.TargetPath
		out.NewXML = editVolumeXML(raw, view, out.AfterData, "vdc", domain.SecondaryDataSerial)
	case "promote":
		if view.DataPath != path || view.Serial == "" {
			return out, denyOwnership("promotion requires the selected secondary DATA and its stable serial", nil)
		}
		withoutSecondary := editVolumeXML(raw, view, "", "vdc", "")
		primary, err := inspectVolumeXML(withoutSecondary, "vdb")
		if err != nil {
			return out, err
		}
		oldProtected := false
		for _, v := range vm.Volumes {
			if v.Path == primary.DataPath && v.Path != path && v.OwnerVmID == vm.VmID &&
				v.Kind == "data" && v.DataProtected {
				oldProtected = true
			}
		}
		if !oldProtected {
			return out, denyOwnership("primary DATA must be retained under its original ownership", nil)
		}
		withoutDATA := editVolumeXML(withoutSecondary, primary, "", "vdb", "")
		empty, err := inspectVolumeXML(withoutDATA, "vdb")
		if err != nil {
			return out, err
		}
		out.NewXML = editVolumeXML(withoutDATA, empty, path, "vdb", view.Serial)
		out.AfterData, out.PromotionOutside, out.PromotionSerial = "", empty.OutsideSHA, view.Serial
	case "resize":
		if view.DataPath == path {
			return out, denyUsage("detach DATA before clone-and-grow resize", nil)
		}
		out.TargetBytes, err = overlaySizeBytes(r.SizeGB)
		if err != nil {
			return out, err
		}
		if out.TargetBytes <= out.VirtualBytes {
			return out, denyUsage("resize only grows; source DATA is retained", nil)
		}
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(vm.VmID+"\x00"+r.Token)))[:32]
	out.LockPath = filepath.Join(filepath.Dir(path), ".i02-"+key+".lock")
	if r.Action == "snapshot" || r.Action == "restore" || r.Action == "resize" {
		out.OutputID = "i02-" + key
		out.TargetPath = filepath.Join(filepath.Dir(path), out.OutputID+".qcow2")
		if _, err := p.volumeFile(vm, out.TargetPath); err != nil {
			return out, err
		}
		if _, err := os.Lstat(out.TargetPath); !os.IsNotExist(err) {
			return out, denyOwnership("output already exists; reconcile original operation", nil)
		}
		var stat syscall.Statfs_t
		if err := syscall.Statfs(filepath.Dir(path), &stat); err != nil {
			return out, err
		}
		need := out.TargetBytes
		if uint64(st.Size()) > need {
			need = uint64(st.Size())
		}
		if need > ^uint64(0)-(64<<20) || stat.Bsize <= 0 || stat.Bavail > (^uint64(0)/uint64(stat.Bsize)) || uint64(stat.Bavail)*uint64(stat.Bsize) < need+(64<<20) {
			return out, &policy.Error{Code: domain.CodeStorageFull, Message: "insufficient DATA copy/growth headroom"}
		}
	}
	return out, nil
}

func (p *LibvirtDisposable) AssertColdVolume(name, uuid string) error {
	reader, ok := p.Ops.(interface{ CheckColdData(string, string) error })
	if !ok {
		return denyUsage("cold DATA metadata guard unavailable", nil)
	}
	return reader.CheckColdData(name, uuid)
}

// LockVolume is a process mutex only; the SQLite journal/fence remains authority.
// Children inherit the FD, retaining exclusion if the daemon dies mid-command.
func (p *LibvirtDisposable) LockVolume(plan VolumePlan) (*os.File, error) {
	if filepath.Dir(plan.LockPath) != filepath.Dir(plan.Source.Path) || !strings.HasPrefix(filepath.Base(plan.LockPath), ".i02-") {
		return nil, denyOwnership("invalid volume lock binding", nil)
	}
	fd, err := syscall.Open(plan.LockPath, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), plan.LockPath)
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, denyOwnership("unsafe volume mutex", nil)
	}
	identity, ok := st.Sys().(*syscall.Stat_t)
	if !ok || identity.Nlink != 1 {
		f.Close()
		return nil, denyOwnership("volume mutex inode aliases another path", nil)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, denyOwnership("volume process still owns mutex", nil)
	}
	return f, nil
}

func volumeCommand(ctx context.Context, lock *os.File, args ...string) error {
	cmd := exec.CommandContext(ctx, "qemu-img", args...)
	cmd.ExtraFiles = []*os.File{lock}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return mapENOSPC(&policy.Error{Code: domain.CodeUnknownState, Message: "volume image command failed", Details: map[string]any{"stderr": trimOut(out)}})
	}
	return nil
}

func (p *LibvirtDisposable) checkVolumeSource(plan VolumePlan) error {
	if _, err := p.volumeFile(plan.VM, plan.Source.Path); err != nil {
		return err
	}
	st, err := os.Lstat(plan.Source.Path)
	if err != nil || !st.Mode().IsRegular() {
		return denyOwnership("DATA file identity missing", nil)
	}
	id, ok := st.Sys().(*syscall.Stat_t)
	if !ok || uint64(id.Dev) != plan.SourceDevice || id.Ino != plan.SourceInode {
		return denyOwnership("DATA file identity changed", nil)
	}
	if plan.SourceSHA == "" {
		if plan.SourceSize < 1 || st.Size() != plan.SourceSize || st.ModTime().UnixNano() != plan.SourceMTime {
			return denyOwnership("secondary DATA source changed during cold operation", nil)
		}
		return nil
	}
	hash, err := fileSHA256(plan.Source.Path)
	if err != nil {
		return err
	}
	if hash != plan.SourceSHA {
		return denyOwnership("source DATA changed", nil)
	}
	return nil
}

func (p *LibvirtDisposable) volumeXMLState(plan VolumePlan, want string) error {
	raw, ok, err := p.Ops.GetXML(plan.VM.Name)
	if err != nil {
		return err
	}
	if !ok {
		return denyOwnership("domain missing", nil)
	}
	view, err := inspectVolumeXML(raw, plan.Request.DataTarget())
	if err != nil {
		return err
	}
	if plan.Request.Action == "promote" && want == plan.AfterData {
		primary, err := inspectVolumeXML(raw, "vdb")
		if err != nil {
			return err
		}
		if view.UUID != plan.VM.LibvirtUUID || view.Name != plan.VM.Name || view.DataPath != "" ||
			primary.OutsideSHA != plan.PromotionOutside || primary.DataPath != plan.Source.Path ||
			primary.Serial != plan.PromotionSerial {
			return denyOwnership("promoted DATA definition differs from original intent", nil)
		}
		return nil
	}
	if plan.Request.Action == domain.SecondaryDataCreate && want == plan.AfterData &&
		view.Serial != domain.SecondaryDataSerial {
		return denyOwnership("secondary DATA serial differs from original intent", nil)
	}
	if view.UUID != plan.VM.LibvirtUUID || view.Name != plan.VM.Name || view.OutsideSHA != plan.OutsideSHA || view.DataPath != want ||
		(plan.Request.Action == "attach" && want != plan.BeforeData && view.Serial != plan.Request.Serial) {
		return denyOwnership("cold domain configuration differs from volume intent", nil)
	}
	return nil
}

func (p *LibvirtDisposable) ApplyVolume(ctx context.Context, plan VolumePlan, lock *os.File, recheck func() error) error {
	if err := recheck(); err != nil {
		return err
	}
	if err := p.checkVolumeSource(plan); err != nil {
		return err
	}
	if err := p.volumeXMLState(plan, plan.BeforeData); err != nil {
		return err
	}
	if plan.Request.Action == domain.SecondaryDataCreate {
		if err := p.checkSecondarySpace(plan.VM, plan.TargetBytes); err != nil {
			return err
		}
		target, err := os.OpenFile(plan.TargetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if err := target.Close(); err != nil {
			return err
		}
		if err := volumeCommand(ctx, lock, "create", "-f", "qcow2", plan.TargetPath, fmt.Sprintf("%d", plan.TargetBytes)); err != nil {
			return err
		}
		if err := p.verifySecondaryImage(ctx, plan.TargetPath, plan.TargetBytes); err != nil {
			return err
		}
	} else if plan.TargetPath != "" {
		target, err := os.OpenFile(plan.TargetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		source, err := os.Open(plan.Source.Path)
		if err != nil {
			target.Close()
			return err
		}
		copyBytes := p.VolumeCopy
		if copyBytes == nil {
			copyBytes = io.Copy
		}
		_, err = copyBytes(target, &volumeReader{ctx: ctx, reader: source})
		source.Close()
		if err == nil {
			err = target.Sync()
		}
		closeErr := target.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			if errors.Is(err, syscall.ENOSPC) {
				return &policy.Error{Code: domain.CodeStorageFull, Message: "DATA copy ENOSPC; original retained"}
			}
			return err
		}
		if err := p.checkVolumeSource(plan); err != nil {
			return err
		}
		hash, err := fileSHA256(plan.TargetPath)
		if err != nil || hash != plan.SourceSHA {
			return denyOwnership("DATA copy checksum mismatch", nil)
		}
		if plan.Request.Action == "resize" {
			if err := recheck(); err != nil {
				return err
			}
			if err := volumeCommand(ctx, lock, "resize", "-f", "qcow2", plan.TargetPath, fmt.Sprintf("%d", plan.TargetBytes)); err != nil {
				return err
			}
		}
		if plan.Request.Action == "snapshot" {
			if err := os.Chmod(plan.TargetPath, 0444); err != nil {
				return err
			}
		}
	}
	if plan.Request.Action == "attach" || plan.Request.Action == "detach" || plan.Request.Action == "promote" ||
		plan.Request.Action == domain.SecondaryDataCreate {
		if err := recheck(); err != nil {
			return err
		}
		if err := p.volumeXMLState(plan, plan.BeforeData); err != nil {
			return err
		}
		definer, ok := p.Ops.(interface{ DefineXMLOnly(string) (string, error) })
		if !ok {
			return denyUsage("cold XML definition unavailable", nil)
		}
		uuid, err := definer.DefineXMLOnly(plan.NewXML)
		if err != nil {
			return err
		}
		if uuid != plan.VM.LibvirtUUID {
			return denyOwnership("defined volume domain UUID differs", nil)
		}
	}
	return nil
}

type volumeReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *volumeReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(b)
}

// ObserveVolume never repeats an effect. Completion requires actual XML/bytes;
// abort is permitted only with the original XML and unchanged original DATA.
func (p *LibvirtDisposable) ObserveVolume(ctx context.Context, plan VolumePlan, lock *os.File, abort bool) (domain.VmRecord, error) {
	vm := plan.VM
	if err := p.checkVolumeSource(plan); err != nil {
		return vm, err
	}
	want := plan.AfterData
	if abort {
		want = plan.BeforeData
	}
	if err := p.volumeXMLState(plan, want); err != nil {
		return vm, err
	}
	vm.DataProtected = true
	for i := range vm.Volumes {
		if vm.Volumes[i].VolumeID == plan.Source.VolumeID &&
			vm.Volumes[i].Profile != domain.SecondaryDataProfile && plan.Request.Action != domain.SecondaryDataCreate {
			vm.Volumes[i].Profile = ColdDataProfile
		}
	}
	if plan.Request.Action == domain.SecondaryDataCreate {
		if err := p.verifySecondaryMount(vm); err != nil {
			return vm, err
		}
		info, err := os.Lstat(plan.TargetPath)
		if abort && os.IsNotExist(err) {
			return vm, nil
		}
		if abort || err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return vm, denyOwnership("secondary DATA file requires reconciliation", nil)
		}
		if err := p.verifySecondaryImage(ctx, plan.TargetPath, plan.TargetBytes); err != nil {
			return vm, err
		}
		for _, path := range []string{plan.TargetPath, filepath.Dir(plan.TargetPath)} {
			f, err := os.Open(path)
			if err != nil {
				return vm, err
			}
			err = f.Sync()
			f.Close()
			if err != nil {
				return vm, err
			}
		}
		vm.Volumes = append(vm.Volumes, domain.Volume{VolumeID: domain.SecondaryDataID, Path: plan.TargetPath,
			Kind: "data", OwnerVmID: vm.VmID, DataProtected: true, Profile: domain.SecondaryDataProfile})
		return vm, nil
	}
	if plan.TargetPath != "" {
		if _, err := p.volumeFile(vm, plan.TargetPath); err != nil {
			return vm, err
		}
		st, err := os.Lstat(plan.TargetPath)
		if abort && os.IsNotExist(err) {
			return vm, nil
		}
		if err != nil || !st.Mode().IsRegular() {
			return vm, denyOwnership("volume output missing or unsafe", nil)
		}
		kind := "data"
		hash := ""
		if abort {
			kind = "data_retained"
		} else {
			size, err := p.qemuVirtualSize(plan.TargetPath)
			if err != nil {
				return vm, err
			}
			if size != plan.TargetBytes {
				return vm, denyOwnership("volume output size differs", nil)
			}
			hash, err = fileSHA256(plan.TargetPath)
			if err != nil {
				return vm, err
			}
			if plan.Request.Action == "resize" {
				if err := volumeCommand(ctx, lock, "compare", "-f", "qcow2", "-F", "qcow2", plan.Source.Path, plan.TargetPath); err != nil {
					return vm, err
				}
			} else if hash != plan.SourceSHA {
				return vm, denyOwnership("snapshot/restore bytes differ", nil)
			}
			if plan.Request.Action == "snapshot" {
				kind = "data_snapshot"
				if st.Mode().Perm()&0222 != 0 {
					return vm, denyOwnership("snapshot is writable", nil)
				}
			} else {
				hash = ""
			}
		}
		vm.Volumes = append(vm.Volumes, domain.Volume{VolumeID: plan.OutputID, Path: plan.TargetPath, Kind: kind, OwnerVmID: vm.VmID, DataProtected: true, Profile: ColdDataProfile, SHA256: hash})
		// Durability completion is safe after a crash; no command or data write
		// is repeated. Persist both retained output and its directory before DB.
		for _, path := range []string{plan.TargetPath, filepath.Dir(plan.TargetPath)} {
			f, err := os.Open(path)
			if err != nil {
				return vm, err
			}
			err = f.Sync()
			f.Close()
			if err != nil {
				return vm, err
			}
		}
	}
	return vm, nil
}

func VolumePlanJSON(plan VolumePlan) (string, error) {
	b, err := json.Marshal(plan)
	return string(b), err
}
