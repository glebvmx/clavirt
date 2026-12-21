package provisioner

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// SystemDiskOps acts on the active writable disk identified by the owner.
// Both methods verify live and persistent XML on the same domain handle.
type SystemDiskOps interface {
	SystemDiskCapacity(SystemDisk) (uint64, error)
	GrowSystemDisk(disk SystemDisk, fromBytes, toBytes uint64) error
}

type SystemDisk struct {
	Name, UUID, Path, Base string
	Data                   bool
}

func (d SystemDisk) Target() string {
	if d.Data {
		return "vdb"
	}
	return "vda"
}

func (p *LibvirtDisposable) DataDiskBinding(vm domain.VmRecord, volumeID string) (SystemDisk, error) {
	if vm.State != domain.VmActive || !vm.DataProtected || validateUUID(vm.LibvirtUUID) != nil ||
		validateSafeID("name", vm.Name) != nil {
		return SystemDisk{}, denyOwnership("running managed VM with protected DATA required", nil)
	}
	path, err := p.containPath(p.dataPath(vm.Name, "data"))
	if err != nil {
		return SystemDisk{}, err
	}
	found := false
	for _, v := range vm.Volumes {
		if v.Path != path && v.VolumeID != volumeID {
			continue
		}
		if found || v.Path != path || v.VolumeID != volumeID || v.Kind != "data" ||
			v.OwnerVmID != vm.VmID || !v.DataProtected || v.Profile != "" || v.SHA256 != "" {
			return SystemDisk{}, denyOwnership("DATA disk receipt differs", nil)
		}
		found = true
	}
	if !found {
		return SystemDisk{}, denyOwnership("DATA disk receipt missing", nil)
	}
	if err := checkGrowDiskFile(path); err != nil {
		return SystemDisk{}, err
	}
	return SystemDisk{Name: vm.Name, UUID: vm.LibvirtUUID, Path: path, Data: true}, nil
}

// SystemDiskBinding binds the journal receipt to this storage root and generation.
func (p *LibvirtDisposable) SystemDiskBinding(vm domain.VmRecord) (SystemDisk, error) {
	var disk SystemDisk
	if vm.State != domain.VmActive || validateUUID(vm.LibvirtUUID) != nil ||
		validateSafeID("name", vm.Name) != nil || validateSafeID("generation", vm.ActiveGenerationID) != nil {
		return disk, denyOwnership("running managed generation required", nil)
	}
	active := false
	for _, g := range vm.Generations {
		if !g.Active {
			continue
		}
		if active || g.GenerationID != vm.ActiveGenerationID {
			return disk, denyOwnership("active generation differs from the journal", nil)
		}
		digest, err := normalizeDigest(g.ImageDigest)
		if err != nil {
			return disk, err
		}
		disk.Base, err = p.containPath(filepath.Join(p.SSDRoot, "base", "sha256", digest, "image.qcow2"))
		if err != nil {
			return disk, err
		}
		base, err := os.Lstat(disk.Base)
		if err != nil {
			return disk, err
		}
		if !base.Mode().IsRegular() {
			return disk, denyOwnership("managed backing image unavailable", nil)
		}
		active = true
	}
	if !active {
		return disk, denyOwnership("journal has no active generation", nil)
	}
	path, err := p.containPath(p.osPath(vm.Name, vm.ActiveGenerationID))
	if err != nil {
		return disk, err
	}
	found := false
	for _, v := range vm.Volumes {
		if v.Path != path && v.VolumeID != vm.ActiveGenerationID+"-os" {
			continue
		}
		if found || v.VolumeID != vm.ActiveGenerationID+"-os" || v.Path != path ||
			v.Kind != "generation" || v.OwnerVmID != vm.VmID || v.DataProtected {
			return disk, denyOwnership("system disk receipt differs", nil)
		}
		found = true
	}
	if !found {
		return disk, denyOwnership("system disk receipt missing", nil)
	}
	if err := checkGrowDiskFile(path); err != nil {
		return disk, err
	}
	disk.Name, disk.UUID, disk.Path = vm.Name, vm.LibvirtUUID, path
	return disk, nil
}

func checkGrowDiskFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	id, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || !ok || id.Nlink != 1 {
		return denyOwnership("unique regular disk required", nil)
	}
	return nil
}

// CheckSystemDiskXML accepts only the selected owned virtio/qcow2 disk, with no
// shared, mirrored or external data file. It applies to live and boot XML.
func CheckSystemDiskXML(raw string, owned SystemDisk, live bool) error {
	type backing struct {
		Kind   string `xml:"type,attr"`
		Driver struct {
			Type string `xml:"type,attr"`
		} `xml:"format"`
		Source []struct {
			File string `xml:"file,attr"`
		} `xml:"source"`
		Next *struct {
			Kind   string    `xml:"type,attr"`
			Source *struct{} `xml:"source"`
		} `xml:"backingStore"`
	}
	type disk struct {
		subnetDefinitionDisk
		Backing   []backing `xml:"backingStore"`
		Shareable *struct{} `xml:"shareable"`
		Mirror    *struct{} `xml:"mirror"`
		DataStore *struct{} `xml:"dataStore"`
	}
	var doc struct {
		XMLName xml.Name `xml:"domain"`
		Name    string   `xml:"name"`
		UUID    string   `xml:"uuid"`
		Disks   []disk   `xml:"devices>disk"`
	}
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil || doc.Name != owned.Name || doc.UUID != owned.UUID {
		return denyOwnership("system disk domain identity differs", nil)
	}
	found := false
	for _, d := range doc.Disks {
		if d.Target.Device != owned.Target() {
			for _, s := range d.Source {
				if s.File == owned.Path {
					return denyOwnership("another disk uses the active generation", nil)
				}
			}
			continue
		}
		if found || d.Kind != "file" || d.Device != "disk" || d.Driver.Format != "qcow2" || d.Target.Bus != "virtio" ||
			len(d.Source) != 1 || d.Source[0].File != owned.Path || d.Source[0].DataStore != nil || d.Readonly != nil || d.Shareable != nil || d.Mirror != nil || d.DataStore != nil {
			return denyOwnership("system disk source or role differs", nil)
		}
		// Boot XML may omit the chain discovered by QEMU. A running domain
		// must report the managed overlay backed by its pinned CAS image.
		if len(d.Backing) > 1 || (live && len(d.Backing) == 0) {
			return denyOwnership("system disk backing chain unavailable", nil)
		}
		if len(d.Backing) == 1 {
			b := d.Backing[0]
			if owned.Data {
				if b.Kind != "" || b.Driver.Type != "" || len(b.Source) != 0 || b.Next != nil {
					return denyOwnership("DATA disk must be independent", nil)
				}
			} else if b.Kind != "file" || b.Driver.Type != "qcow2" || len(b.Source) != 1 || b.Source[0].File != owned.Base ||
				(b.Next != nil && (b.Next.Kind != "" || b.Next.Source != nil)) {
				return denyOwnership("system disk backing image differs from active generation", nil)
			}
		}
		found = true
	}
	if !found {
		return denyOwnership("active system disk missing", nil)
	}
	return nil
}

func CheckDiskGrowSpace(path string, deltaBytes uint64) error {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return err
	}
	if stat.Bsize <= 0 || stat.Bavail < deltaBytes/uint64(stat.Bsize) ||
		(stat.Bavail == deltaBytes/uint64(stat.Bsize) && deltaBytes%uint64(stat.Bsize) != 0) {
		return &policy.Error{Code: domain.CodeStorageFull, Message: "pool lacks space for requested disk growth"}
	}
	return nil
}
