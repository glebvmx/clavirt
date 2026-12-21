package provisioner

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
)

// removeAddedPCIERootPort removes only the root port used by the secondary
// disk. All remaining persistent configuration must match the original plan.
func removeAddedPCIERootPort(raw string) (string, error) {
	var doc struct {
		Disks []struct {
			Target struct {
				Dev string `xml:"dev,attr"`
			} `xml:"target"`
			Address struct {
				Type string `xml:"type,attr"`
				Bus  string `xml:"bus,attr"`
			} `xml:"address"`
		} `xml:"devices>disk"`
	}
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil {
		return "", err
	}
	bus := -1
	for _, disk := range doc.Disks {
		if disk.Target.Dev == "vdc" && disk.Address.Type == "pci" {
			n, err := strconv.ParseUint(disk.Address.Bus, 0, 8)
			if err != nil || n == 0 || bus != -1 {
				return "", fmt.Errorf("secondary PCI address differs")
			}
			bus = int(n)
		}
	}
	if bus < 1 {
		return "", fmt.Errorf("secondary PCI address unavailable")
	}
	// Refuse a controller shared by another device, including non-disk devices.
	check := xml.NewDecoder(strings.NewReader(raw))
	var path []string
	var deviceTarget string
	for {
		token, err := check.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		switch v := token.(type) {
		case xml.StartElement:
			path = append(path, v.Name.Local)
			if len(path) == 3 && path[0] == "domain" && path[1] == "devices" {
				deviceTarget = ""
			}
			if len(path) == 4 && path[0] == "domain" && path[1] == "devices" && path[2] == "disk" && path[3] == "target" {
				for _, a := range v.Attr {
					if a.Name.Local == "dev" {
						deviceTarget = a.Value
					}
				}
			}
			if len(path) == 4 && path[0] == "domain" && path[1] == "devices" && path[3] == "address" {
				attrs := map[string]string{}
				for _, a := range v.Attr {
					attrs[a.Name.Local] = a.Value
				}
				n, err := strconv.ParseUint(attrs["bus"], 0, 8)
				if attrs["type"] == "pci" && err == nil && int(n) == bus &&
					(path[2] != "disk" || deviceTarget != "vdc") {
					return "", fmt.Errorf("secondary PCI controller is shared")
				}
			}
		case xml.EndElement:
			path = path[:len(path)-1]
		}
	}
	decoder := xml.NewDecoder(strings.NewReader(raw))
	var stack []string
	start := -1
	count := 0
	for {
		before := int(decoder.InputOffset())
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		switch v := token.(type) {
		case xml.StartElement:
			stack = append(stack, v.Name.Local)
			if strings.Join(stack, "/") == "domain/devices/controller" {
				attrs := map[string]string{}
				for _, a := range v.Attr {
					attrs[a.Name.Local] = a.Value
				}
				if attrs["type"] == "pci" && attrs["model"] == "pcie-root-port" && attrs["index"] == strconv.Itoa(bus) {
					start = before
					count++
				}
			}
		case xml.EndElement:
			if strings.Join(stack, "/") == "domain/devices/controller" && start >= 0 {
				if count != 1 {
					return "", fmt.Errorf("ambiguous added PCI controller")
				}
				return raw[:start] + raw[int(decoder.InputOffset()):], nil
			}
			stack = stack[:len(stack)-1]
		}
	}
	return "", fmt.Errorf("secondary PCI controller unavailable")
}

// The QEMU process must already hold the observed DATA inodes. This binds
// filenames to the storage that is actually attached to the running guest.
func VerifyQEMUDataInodes(vm domain.VmRecord, files ...os.FileInfo) error {
	return verifyQEMUDataInodesAt(vm, "/run/libvirt/qemu", "/proc", files...)
}

func verifyQEMUDataInodesAt(vm domain.VmRecord, pidDir, procDir string, files ...os.FileInfo) error {
	if len(files) == 0 || vm.LibvirtUUID == "" {
		return denyOwnership("no DATA inodes to verify", nil)
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if name == "" || filepath.Base(name) != name {
		return denyOwnership("QEMU name invalid", nil)
	}
	pidFile := filepath.Join(pidDir, name+".pid")
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return denyOwnership("QEMU PID unavailable", nil)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid < 1 {
		return denyOwnership("QEMU PID invalid", nil)
	}
	proc := filepath.Join(procDir, strconv.Itoa(pid))
	args, err := os.ReadFile(filepath.Join(proc, "cmdline"))
	if err != nil || !strings.Contains(string(args), vm.LibvirtUUID) {
		return denyOwnership("QEMU process identity differs", nil)
	}
	entries, err := os.ReadDir(filepath.Join(proc, "fd"))
	if err != nil {
		return denyOwnership("QEMU DATA descriptors unavailable", nil)
	}
	open := make([]bool, len(files))
	for _, entry := range entries {
		info, err := os.Stat(filepath.Join(proc, "fd", entry.Name()))
		if err != nil {
			continue
		}
		for i, file := range files {
			open[i] = open[i] || os.SameFile(file, info)
		}
	}
	for _, found := range open {
		if !found {
			return denyOwnership("QEMU does not hold the verified DATA inodes", nil)
		}
	}
	return nil
}

// ObserveRunningSecondary performs no host mutation. The previous owner fence
// is retained until the exact new disk is observed in both domain definitions.
func (p *LibvirtDisposable) ObserveRunningSecondary(ctx context.Context, plan VolumePlan) (domain.VmRecord, error) {
	vm := plan.VM
	if plan.Request.Action != domain.SecondaryDataCreate || plan.Request.VolumeID != "data-1" ||
		p.ProjectSecondaryData == nil || !p.ProjectSecondaryData.Matches(vm) || plan.TargetPath != p.secondaryDataPath(vm) ||
		plan.TargetBytes != uint64(p.ProjectSecondaryData.SizeGB)<<30 {
		return vm, denyOwnership("running secondary intent differs", nil)
	}
	if err := p.verifySecondaryMount(vm); err != nil {
		return vm, err
	}
	src, err := os.Lstat(plan.Source.Path)
	if err != nil || !src.Mode().IsRegular() {
		return vm, denyOwnership("original DATA unavailable", nil)
	}
	id, ok := src.Sys().(*syscall.Stat_t)
	if !ok || uint64(id.Dev) != plan.SourceDevice || id.Ino != plan.SourceInode {
		return vm, denyOwnership("original DATA inode differs", nil)
	}
	st, err := os.Lstat(plan.TargetPath)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return vm, denyOwnership("secondary DATA unavailable", nil)
	}
	observer, ok := p.Ops.(interface{ GetInactiveXMLDesc(string) (string, error) })
	if !ok {
		return vm, denyOwnership("persistent XML observer unavailable", nil)
	}
	persistent, err := observer.GetInactiveXMLDesc(vm.Name)
	if err != nil {
		return vm, err
	}
	view, err := inspectVolumeXML(persistent, "vdc")
	if err != nil || view.Name != vm.Name || view.UUID != vm.LibvirtUUID ||
		view.DataPath != plan.TargetPath || view.Serial != domain.SecondaryDataSerial {
		return vm, denyOwnership("persistent secondary identity differs", nil)
	}
	if view.OutsideSHA != plan.OutsideSHA {
		reduced, err := removeAddedPCIERootPort(persistent)
		if err != nil {
			return vm, err
		}
		without, err := inspectVolumeXML(reduced, "vdc")
		if err != nil || without.OutsideSHA != plan.OutsideSHA {
			return vm, denyOwnership("persistent configuration differs beyond secondary root port", nil)
		}
	}
	primary, err := inspectVolumeXML(persistent, "vdb")
	if err != nil || primary.DataPath != plan.Source.Path || primary.Name != vm.Name || primary.UUID != vm.LibvirtUUID {
		return vm, denyOwnership("persistent original DATA differs", nil)
	}
	live, found, err := p.Ops.GetXML(vm.Name)
	if err != nil || !found {
		return vm, denyOwnership("running XML unavailable", nil)
	}
	for _, target := range []struct{ slot, path, serial string }{
		{"vdb", plan.Source.Path, primary.Serial},
		{"vdc", plan.TargetPath, domain.SecondaryDataSerial},
	} {
		view, err := inspectVolumeXML(live, target.slot)
		if err != nil || view.Name != vm.Name || view.UUID != vm.LibvirtUUID ||
			view.DataPath != target.path || (target.serial != "" && view.Serial != target.serial) {
			return vm, denyOwnership("running disk differs from original intent", nil)
		}
	}
	if err := VerifyQEMUDataInodes(vm, src, st); err != nil {
		return vm, err
	}
	if err := p.verifySecondaryImageShared(ctx, plan.TargetPath, plan.TargetBytes); err != nil {
		return vm, err
	}
	srcAfter, srcErr := os.Lstat(plan.Source.Path)
	dstAfter, dstErr := os.Lstat(plan.TargetPath)
	persistentAfter, persistentErr := observer.GetInactiveXMLDesc(vm.Name)
	liveAfter, found, liveErr := p.Ops.GetXML(vm.Name)
	if srcErr != nil || dstErr != nil || !os.SameFile(src, srcAfter) || !os.SameFile(st, dstAfter) ||
		persistentErr != nil || persistentAfter != persistent || liveErr != nil || !found || liveAfter != live {
		return vm, denyOwnership("DATA or VM XML changed during observation", nil)
	}
	if err := VerifyQEMUDataInodes(vm, srcAfter, dstAfter); err != nil {
		return vm, err
	}
	vm.State = domain.VmActive
	vm.Volumes = append(vm.Volumes, domain.Volume{VolumeID: domain.SecondaryDataID, Path: plan.TargetPath,
		Kind: "data", OwnerVmID: vm.VmID, DataProtected: true, Profile: domain.SecondaryDataProfile})
	return vm, nil
}
