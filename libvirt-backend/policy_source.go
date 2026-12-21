package libvirtbackend

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
)

// Read-only metadata, not a raw-byte/capture/guest-health or lifecycle grant.
type policySourceObservation struct {
	Identity            executor.ColdMigrateNodeIdentity `json:"identity"`
	OwnerSHA256         string                           `json:"owner_sha256"`
	PersistentXMLSHA256 string                           `json:"persistent_xml_sha256"`
	RuntimeXMLSHA256    string                           `json:"runtime_xml_sha256"`
	FilesSHA256         string                           `json:"files_sha256"`
}
type policySourceReader struct {
	observe func() (executor.ColdMigrateDefinitionObservation, error)
	runtime func() (string, error)
	file    func(string) (string, error)
}
type policyDiskXML struct {
	Type   string `xml:"type,attr"`
	Device string `xml:"device,attr"`
	Driver struct {
		Type string `xml:"type,attr"`
	} `xml:"driver"`
	Source struct {
		File string `xml:"file,attr"`
	} `xml:"source"`
	Target struct {
		Device string `xml:"dev,attr"`
		Bus    string `xml:"bus,attr"`
	} `xml:"target"`
	ReadOnly *struct{}         `xml:"readonly"`
	Backing  *policyBackingXML `xml:"backingStore"`
}
type policyBackingXML struct {
	Type   string `xml:"type,attr"`
	Format struct {
		Type string `xml:"type,attr"`
	} `xml:"format"`
	Source struct {
		File string `xml:"file,attr"`
	} `xml:"source"`
	Backing *policyBackingXML `xml:"backingStore"`
}
type policyNICXML struct {
	Type   string `xml:"type,attr"`
	Source struct {
		Network   string `xml:"network,attr"`
		Portgroup string `xml:"portgroup,attr"`
		Bridge    string `xml:"bridge,attr"`
	} `xml:"source"`
	MAC struct {
		Address string `xml:"address,attr"`
	} `xml:"mac"`
	Model struct {
		Type string `xml:"type,attr"`
	} `xml:"model"`
}
type policyResourceXML struct {
	XMLName       xml.Name
	Spec          migrationGuestSpec `xml:"-"`
	Name          string             `xml:"name"`
	CurrentMemory struct {
		Unit  string `xml:"unit,attr"`
		Value uint64 `xml:",chardata"`
	} `xml:"currentMemory"`
	Disks       []policyDiskXML `xml:"devices>disk"`
	Interfaces  []policyNICXML  `xml:"devices>interface"`
	Hostdev     []struct{}      `xml:"devices>hostdev"`
	Filesystems []struct{}      `xml:"devices>filesystem"`
	TPM         []struct{}      `xml:"devices>tpm"`
	Shmem       []struct{}      `xml:"devices>shmem"`
	Commandline []struct{}      `xml:"commandline"`
}

func policyOwnerSHA(vm domain.VmRecord) string { raw, _ := json.Marshal(vm); return archiveHash(raw) }

func policySourceResources(raw string) (policyResourceXML, error) {
	return policySourceResourcesFor(raw, false)
}
func policySourceResourcesFor(raw string, allowBridge bool) (policyResourceXML, error) {
	var v policyResourceXML
	if len(raw) == 0 || len(raw) > 4<<20 || xml.Unmarshal([]byte(raw), &v) != nil || xml.Unmarshal([]byte(raw), &v.Spec) != nil || v.XMLName.Local != "domain" || v.XMLName.Space != "" || len(v.Hostdev)+len(v.Filesystems)+len(v.TPM)+len(v.Shmem)+len(v.Commandline) > 0 || len(v.Disks) == 0 || len(v.Disks) > 128 || len(v.Interfaces) > 32 {
		return v, fmt.Errorf("unsupported policy source resource XML")
	}
	for _, d := range v.Disks {
		if d.Type != "file" || d.Device != "disk" && d.Device != "cdrom" || d.Source.File == "" || d.Target.Device == "" || d.Driver.Type != "raw" && d.Driver.Type != "qcow2" {
			return v, fmt.Errorf("unsupported policy source disk")
		}
	}
	for _, n := range v.Interfaces {
		valid := n.Type == "network" && n.Source.Network != "" && n.Source.Bridge == ""
		if allowBridge && n.Type == "bridge" && n.Source.Bridge != "" && n.Source.Network == "" && n.Source.Portgroup == "" {
			valid = true
		}
		if !valid || n.MAC.Address == "" {
			return v, fmt.Errorf("unsupported policy source NIC")
		}
	}
	return v, nil
}

func collectPolicySource(s LocalBackupSource, vm domain.VmRecord, id executor.ColdMigrateNodeIdentity, r policySourceReader) (policySourceObservation, error) {
	var out policySourceObservation
	if s.bind(vm) != nil || id != s.ColdMigrateNodeIdentity || r.observe == nil || r.runtime == nil || r.file == nil || vm.State != domain.VmActive && vm.State != domain.VmStopped {
		return out, fmt.Errorf("policy source scope/state unavailable")
	}
	var inv importvm.Preview
	if json.Unmarshal(vm.ImportedInventory, &inv) != nil || inv.SchemaVersion != 2 || inv.NodeID != vm.NodeID || inv.UUID != vm.LibvirtUUID || inv.Name != vm.LibvirtName || !inv.Supported || len(inv.Files) == 0 || len(inv.Files) > 128 {
		return out, fmt.Errorf("policy source full inventory missing")
	}
	return collectPolicyInventory(vm, inv, id, r, false, false, false, func(f importvm.File) bool {
		switch f.Role {
		case "host_emulator", "firmware_loader", "firmware_template":
			return true
		}
		return filepath.Dir(f.Path) == s.Root
	})
}

func collectImportedPolicySource(s ImportedBackupSource, vm domain.VmRecord, id executor.ColdMigrateNodeIdentity, r policySourceReader) (policySourceObservation, error) {
	var out policySourceObservation
	inv, err := s.graphInventory(vm)
	if err != nil || vm.State != domain.VmActive || !vm.DataProtected || vm.Name != vm.LibvirtName || inv.ExistingVMID != vm.VmID || id != s.ColdMigrateNodeIdentity || r.observe == nil || r.runtime == nil || r.file == nil {
		return out, fmt.Errorf("managed imported policy source scope differs")
	}
	return collectPolicyInventory(vm, inv, id, r, true, true, true, func(f importvm.File) bool { return f.Role == "host_emulator" || s.contains(f.Path) })
}

func collectPolicyInventory(vm domain.VmRecord, inv importvm.Preview, id executor.ColdMigrateNodeIdentity, r policySourceReader, normalON, allowBridge, pinIdentities bool, allowed func(importvm.File) bool) (policySourceObservation, error) {
	var out policySourceObservation
	before, err := r.observe()
	if err != nil {
		return out, err
	}
	wantState := "shutoff"
	if vm.State == domain.VmActive {
		wantState = "running"
	}
	if !before.Present || before.UUID != vm.LibvirtUUID || before.Name != vm.LibvirtName || before.State != wantState || before.Autostart != normalON || before.AutostartOnce || archiveHash([]byte(before.XML)) != inv.XMLSHA256 {
		return out, fmt.Errorf("policy source identity/power/boot/configuration differs")
	}
	persistent, err := policySourceResourcesFor(before.XML, allowBridge)
	if err != nil {
		return out, err
	}
	liveRaw, err := r.runtime()
	if err != nil {
		return out, err
	}
	live, err := policySourceResourcesFor(liveRaw, allowBridge)
	if err != nil {
		return out, err
	}
	// Runtime-generated instance IDs, tap targets, aliases and PCI addresses are
	// not ownership facts. Compare explicit hardware/firmware and all disk/NIC
	// bindings; check the live backing closure separately against the inventory.
	for j := range persistent.Disks {
		persistent.Disks[j].Backing = nil
	}
	for j := range live.Disks {
		d := &live.Disks[j]
		var disk *importvm.Disk
		for k := range inv.Disks {
			if inv.Disks[k].Target == d.Target.Device {
				if disk != nil {
					return out, fmt.Errorf("ambiguous policy disk")
				}
				disk = &inv.Disks[k]
			}
		}
		if disk == nil || len(disk.Chain) == 0 || disk.Chain[0].Filename != d.Source.File || disk.Chain[0].Format != d.Driver.Type {
			return out, fmt.Errorf("policy source disk inventory differs")
		}
		{
			back := d.Backing
			for k := 1; k < len(disk.Chain); k++ {
				if back == nil || back.Type != "file" || back.Source.File != disk.Chain[k].Filename || back.Format.Type != disk.Chain[k].Format {
					return out, fmt.Errorf("policy live backing chain differs")
				}
				back = back.Backing
			}
			if back != nil && (back.Type != "" || back.Source.File != "" || back.Format.Type != "" || back.Backing != nil) {
				return out, fmt.Errorf("unexpected policy live backing")
			}
		}
		d.Backing = nil
	}
	if !reflect.DeepEqual(persistent, live) || len(live.Disks) != len(inv.Disks) || persistent.Spec.VCPU != uint64(vm.VCPUs) || persistent.Spec.Memory.Unit != "KiB" || persistent.Spec.Memory.Value != uint64(vm.MemoryMB)*1024 {
		return out, fmt.Errorf("policy source runtime resources differ")
	}
	files := map[string]string{}
	seen := map[string]bool{}
	for _, f := range inv.Files {
		if !allowed(f) {
			return out, fmt.Errorf("policy source file outside configured scope")
		}
		if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path || strings.TrimSpace(f.Path) == "" {
			return out, fmt.Errorf("policy source path invalid")
		}
		identity, e := r.file(f.Path)
		if e != nil || identity == "" || seen[identity] || files[f.Path] != "" || pinIdentities && f.Identity != "" && identity != f.Identity {
			return out, fmt.Errorf("policy source file absent/aliased")
		}
		files[f.Path] = identity
		seen[identity] = true
	}
	after, err := r.observe()
	if err != nil || before != after {
		return out, fmt.Errorf("policy source observation changed")
	}
	again, err := r.runtime()
	if err != nil || liveRaw != again {
		return out, fmt.Errorf("policy source runtime changed")
	}
	for path, want := range files {
		actual, e := r.file(path)
		if e != nil || actual != want {
			return out, fmt.Errorf("policy source file identity changed")
		}
	}
	raw, _ := json.Marshal(files)
	return policySourceObservation{id, policyOwnerSHA(vm), archiveHash([]byte(before.XML)), archiveHash([]byte(liveRaw)), archiveHash(raw)}, nil
}
