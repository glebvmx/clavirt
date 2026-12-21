package provisioner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

func (p *LibvirtDisposable) secondaryDataPath(vm domain.VmRecord) string {
	return filepath.Join(p.vmRoot(vm.Name), "data", "ssd", "home.qcow2")
}

func (p *LibvirtDisposable) verifySecondaryMount(vm domain.VmRecord) error {
	pin := p.ProjectSecondaryData
	if pin == nil || !pin.Valid() || !pin.Matches(vm) {
		return denyOwnership("secondary DATA policy differs", nil)
	}
	path := p.secondaryDataPath(vm)
	if _, err := p.containPath(path); err != nil {
		return err
	}
	mount := filepath.Dir(path)
	canonical, err := filepath.EvalSymlinks(mount)
	if err != nil || canonical != mount {
		return denyOwnership("secondary DATA mount must be canonical", nil)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	check := func(want, binary string, args ...string) error {
		out, err := exec.CommandContext(ctx, binary, args...).Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			return denyOwnership("secondary DATA mount or ZFS authority unavailable", nil)
		}
		return nil
	}
	pool, _, _ := strings.Cut(pin.Dataset, "/")
	if err := check(pin.PoolGUID, "/usr/sbin/zpool", "get", "-Hp", "-o", "value", "guid", pool); err != nil {
		return err
	}
	if err := check(pin.DatasetGUID, "/usr/sbin/zfs", "get", "-Hp", "-o", "value", "guid", pin.Dataset); err != nil {
		return err
	}
	return check(fmt.Sprintf("%s zfs / %s", pin.Dataset, mount), "/usr/bin/findmnt",
		"-rn", "--mountpoint", mount, "--output", "SOURCE,FSTYPE,FSROOT,TARGET")
}

func (p *LibvirtDisposable) checkSecondarySpace(vm domain.VmRecord, bytes uint64) error {
	if err := p.verifySecondaryMount(vm); err != nil {
		return err
	}
	var space syscall.Statfs_t
	if err := syscall.Statfs(filepath.Dir(p.secondaryDataPath(vm)), &space); err != nil {
		return err
	}
	if space.Bsize <= 0 || space.Bavail < (bytes+(5<<30)+uint64(space.Bsize)-1)/uint64(space.Bsize) {
		return denyUsage("secondary DATA dataset has insufficient free space", nil)
	}
	return nil
}

func (p *LibvirtDisposable) verifySecondaryImage(ctx context.Context, path string, bytes uint64) error {
	return p.secondaryImageInfo(ctx, path, bytes, false)
}

func (p *LibvirtDisposable) verifySecondaryImageShared(ctx context.Context, path string, bytes uint64) error {
	return p.secondaryImageInfo(ctx, path, bytes, true)
}

func (p *LibvirtDisposable) secondaryImageInfo(ctx context.Context, path string, bytes uint64, shared bool) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := []string{"info"}
	if shared {
		args = append(args, "-U")
	}
	args = append(args, "-f", "qcow2", "--output=json", path)
	out, err := exec.CommandContext(ctx, "qemu-img", args...).Output()
	if err != nil {
		return denyOwnership("SSD DATA qcow2 metadata unavailable", nil)
	}
	var image struct {
		Format         string `json:"format"`
		VirtualBytes   uint64 `json:"virtual-size"`
		Backing        string `json:"backing-filename"`
		FormatSpecific struct {
			Data struct {
				DataFile string `json:"data-file"`
				Corrupt  bool   `json:"corrupt"`
			} `json:"data"`
		} `json:"format-specific"`
	}
	if json.Unmarshal(out, &image) != nil || image.Format != "qcow2" || image.VirtualBytes != bytes ||
		image.Backing != "" || image.FormatSpecific.Data.DataFile != "" || image.FormatSpecific.Data.Corrupt {
		return denyOwnership("SSD DATA must be an independent qcow2 of the admitted capacity", nil)
	}
	return nil
}

func (p *LibvirtDisposable) VerifySecondaryDataStart(vm domain.VmRecord) error {
	for _, v := range vm.Volumes {
		if v.Profile != domain.SecondaryDataProfile {
			continue
		}
		if !v.DataProtected || v.OwnerVmID != vm.VmID || v.VolumeID != domain.SecondaryDataID ||
			v.Path != p.secondaryDataPath(vm) {
			return denyOwnership("journalled secondary DATA identity differs", nil)
		}
		if err := p.verifySecondaryMount(vm); err != nil {
			return err
		}
		info, err := os.Lstat(v.Path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return denyOwnership("verified SSD DATA file is absent", nil)
		}
		// The versioned journal cannot authorize a replacement fallback file.
		// Bind the mounted dataset and native attached definition before start.
		if p.Ops == nil {
			return denyOwnership("native SSD DATA observer unavailable", nil)
		}
		raw, found, err := p.Ops.GetXML(vm.Name)
		if err != nil || !found {
			return denyOwnership("persistent SSD DATA definition unavailable", nil)
		}
		identity, err := inspectVolumeXML(raw, "vdb")
		if err != nil || identity.Name != vm.Name || identity.UUID != vm.LibvirtUUID {
			return denyOwnership("persistent SSD DATA owner differs", nil)
		}
		_, disks, err := ParseDomainDisks(raw)
		if err != nil {
			return err
		}
		matched := 0
		for _, d := range disks {
			if d.Serial == domain.SecondaryDataSerial && d.Device == "disk" && d.InferredType() == "file" &&
				d.File == v.Path && (d.Target == "vdb" || d.Target == "vdc") {
				matched++
			}
		}
		if matched != 1 {
			return denyOwnership("SSD DATA is not attached to the exact protected VM", nil)
		}
	}
	return nil
}
