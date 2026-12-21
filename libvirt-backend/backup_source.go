package libvirtbackend

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

type backupSourceReader struct {
	observe func(string, string) (executor.ColdMigrateDefinitionObservation, error)
	refresh func() error
	volume  func(string) (string, error)
	// A separate adopted-file provider supplies typed metadata and an explicit
	// bounded path predicate. Legacy volume readers retain their flat-pool gate.
	file        func(string, string, string) (executor.BackupSourceFile, error)
	pathAllowed func(string) bool
	network     func(string) (string, error)
	// bridge must resolve exactly one active persistent managed network.
	bridge func(string) (string, error)
}

func backupSourceBinding(d executor.ColdMigrateDestination, vm domain.VmRecord) error {
	if err := d.Validate(); err != nil {
		return err
	}
	return backupSourceIdentity(d.ColdMigrateNodeIdentity, vm)
}

func backupSourceIdentity(d executor.ColdMigrateNodeIdentity, vm domain.VmRecord) error {
	id, err := executor.ParseAllowHostMutateUUID(vm.LibvirtUUID)
	if vm.NodeID != d.ID || vm.VmID == "" || vm.Version <= 0 || !vm.DataProtected || vm.LibvirtName == "" || err != nil || id != vm.LibvirtUUID || id == "00000000-0000-0000-0000-000000000000" {
		return fmt.Errorf("backup source VM does not bind configured owner node")
	}
	return nil
}

func collectBackupSource(d executor.ColdMigrateDestination, vm domain.VmRecord, r backupSourceReader) (executor.BackupSourceObservation, error) {
	var out executor.BackupSourceObservation
	if err := backupSourceBinding(d, vm); err != nil {
		return out, err
	}
	return collectBackupSourceMetadata(d, vm, r)
}

// Transport and owner binding must be validated by the remote or local caller.
func collectBackupSourceMetadata(d executor.ColdMigrateDestination, vm domain.VmRecord, r backupSourceReader) (executor.BackupSourceObservation, error) {
	var out executor.BackupSourceObservation
	if r.observe == nil || r.refresh == nil || r.network == nil || (r.volume == nil) == (r.file == nil) || (r.file == nil) != (r.pathAllowed == nil) {
		return out, fmt.Errorf("backup source metadata reader unavailable")
	}
	before, err := r.observe(vm.LibvirtUUID, vm.LibvirtName)
	if err != nil {
		return out, err
	}
	if !before.Present || before.UUID != vm.LibvirtUUID || before.Name != vm.LibvirtName || before.State != "shutoff" || before.Autostart || before.AutostartOnce {
		return out, fmt.Errorf("backup source must be persistent shutoff with both autostart modes off")
	}
	var dom struct {
		XMLName xml.Name `xml:"domain"`
		UUID    string   `xml:"uuid"`
		Name    string   `xml:"name"`
		OS      struct {
			NVRAM *struct {
				Text   string    `xml:",chardata"`
				Source *struct{} `xml:"source"`
			} `xml:"nvram"`
		} `xml:"os"`
		Devices struct {
			Disks []struct {
				Type   string `xml:"type,attr"`
				Device string `xml:"device,attr"`
				Driver struct {
					Type string `xml:"type,attr"`
				} `xml:"driver"`
				Source struct {
					File string `xml:"file,attr"`
				} `xml:"source"`
				Readonly *struct{} `xml:"readonly"`
			} `xml:"disk"`
			Interfaces []struct {
				Type   string `xml:"type,attr"`
				Source struct {
					Network string `xml:"network,attr"`
					Bridge  string `xml:"bridge,attr"`
				} `xml:"source"`
			} `xml:"interface"`
			Filesystems []struct{} `xml:"filesystem"`
			Hostdevs    []struct{} `xml:"hostdev"`
		} `xml:"devices"`
	}
	if len(before.XML) > 4<<20 || xml.Unmarshal([]byte(before.XML), &dom) != nil || dom.UUID != vm.LibvirtUUID || dom.Name != vm.LibvirtName || len(dom.Devices.Filesystems) > 0 || len(dom.Devices.Hostdevs) > 0 {
		return out, fmt.Errorf("unsupported backup source XML identity/resources")
	}
	if err = r.refresh(); err != nil {
		return out, err
	} // libvirt inventory metadata refresh; no VM/file writes
	files := map[string]executor.BackupSourceFile{}
	isoCDROM := map[string]bool{}
	for _, disk := range dom.Devices.Disks {
		if disk.Device == "cdrom" {
			readonly := disk.Readonly != nil && disk.Driver.Type == "raw"
			if prior, ok := isoCDROM[disk.Source.File]; ok {
				readonly = readonly && prior
			}
			isoCDROM[disk.Source.File] = readonly
		}
	}
	visiting := map[string]bool{}
	pathOK := func(p string) bool {
		if r.file != nil {
			return filepath.IsAbs(p) && filepath.Clean(p) == p && r.pathAllowed(p)
		}
		return filepath.IsAbs(p) && filepath.Clean(p) == p && filepath.Dir(p) == d.StorageRoot
	}
	var add func(string, string, string) error
	add = func(path, role, format string) error {
		if !pathOK(path) || visiting[path] {
			return fmt.Errorf("backup source path outside configured pool or cyclic chain")
		}
		if f, ok := files[path]; ok {
			if f.Role != role || format != "" && f.Format != format {
				return fmt.Errorf("backup source resource has incompatible aliases")
			}
			return nil
		}
		if len(files)+len(visiting) >= 128 {
			return fmt.Errorf("backup source file limit exceeded")
		}
		visiting[path] = true
		defer delete(visiting, path)
		if r.file != nil {
			f, err := r.file(path, role, format)
			if err != nil {
				return err
			}
			if f.SourcePath != path || f.Role != role || f.Identity == "" || f.PhysicalBytes <= 0 || f.CapacityBytes <= 0 || f.Modified == "" || f.Changed == "" || f.Format != "qcow2" && f.Format != "raw" || format != "" && f.Format != format {
				return fmt.Errorf("invalid adopted backup file metadata")
			}
			if f.BackingPath != "" {
				if f.Format != "qcow2" || role == "cdrom" || role == "nvram" {
					return fmt.Errorf("invalid adopted backing dependency")
				}
				if err := add(f.BackingPath, "backing", ""); err != nil {
					return err
				}
			}
			files[path] = f
			return nil
		}
		text, err := r.volume(path)
		if err != nil {
			return err
		}
		var vol struct {
			XMLName  xml.Name `xml:"volume"`
			Type     string   `xml:"type,attr"`
			Name     string   `xml:"name"`
			Physical struct {
				Value string `xml:",chardata"`
				Unit  string `xml:"unit,attr"`
			} `xml:"physical"`
			Capacity struct {
				Value string `xml:",chardata"`
				Unit  string `xml:"unit,attr"`
			} `xml:"capacity"`
			Target struct {
				Path   string `xml:"path"`
				Format struct {
					Type string `xml:"type,attr"`
				} `xml:"format"`
				Times struct {
					Modified string `xml:"mtime"`
					Changed  string `xml:"ctime"`
				} `xml:"timestamps"`
			} `xml:"target"`
			Backing struct {
				Path string `xml:"path"`
			} `xml:"backingStore"`
		}
		if len(text) > 1<<20 || xml.Unmarshal([]byte(text), &vol) != nil || vol.Type != "file" || vol.Name != filepath.Base(path) || vol.Target.Path != path {
			return fmt.Errorf("backup source volume identity/type mismatch")
		}
		physical, e1 := strconv.ParseInt(strings.TrimSpace(vol.Physical.Value), 10, 64)
		capacity, e2 := strconv.ParseInt(strings.TrimSpace(vol.Capacity.Value), 10, 64)
		actualFormat := vol.Target.Format.Type
		// Libvirt probes ISO9660 as "iso", while QEMU/domain XML uses raw.
		// Only an exact readonly raw CDROM without backing can be normalized;
		// writable media, disks, dependencies and unknown formats still refuse.
		if actualFormat == "iso" && role == "cdrom" && format == "raw" && isoCDROM[path] && strings.TrimSpace(vol.Backing.Path) == "" && physical == capacity && physical > 0 {
			actualFormat = "raw"
		}
		if vol.Physical.Unit != "bytes" || vol.Capacity.Unit != "bytes" || e1 != nil || e2 != nil || physical <= 0 || capacity <= 0 || actualFormat != "raw" && actualFormat != "qcow2" || format != "" && format != actualFormat || vol.Target.Times.Modified == "" || vol.Target.Times.Changed == "" {
			return fmt.Errorf("backup source raw physical size/format/timestamps unknown")
		}
		backing := strings.TrimSpace(vol.Backing.Path)
		if backing != "" {
			if actualFormat != "qcow2" {
				return fmt.Errorf("raw backup source has backing")
			}
			if err = add(backing, "backing", ""); err != nil {
				return err
			}
		}
		files[path] = executor.BackupSourceFile{SourcePath: path, Role: role, Format: actualFormat, PhysicalBytes: physical, CapacityBytes: capacity, Modified: vol.Target.Times.Modified, Changed: vol.Target.Times.Changed, BackingPath: backing}
		return nil
	}
	disks := 0
	for _, disk := range dom.Devices.Disks {
		if disk.Type != "file" || disk.Device != "disk" && disk.Device != "cdrom" {
			return out, fmt.Errorf("backup source requires file disks/CDROM")
		}
		role, format := "disk", disk.Driver.Type
		if disk.Device == "cdrom" {
			role = "cdrom"
			if format != "raw" {
				return out, fmt.Errorf("backup CDROM must be raw")
			}
		} else {
			disks++
		}
		if format != "raw" && format != "qcow2" {
			return out, fmt.Errorf("backup disk format unknown")
		}
		if err = add(disk.Source.File, role, format); err != nil {
			return out, err
		}
	}
	if disks == 0 {
		return out, fmt.Errorf("backup source has no disk")
	}
	if dom.OS.NVRAM != nil {
		if dom.OS.NVRAM.Source != nil || strings.TrimSpace(dom.OS.NVRAM.Text) == "" {
			return out, fmt.Errorf("unsupported or missing backup NVRAM file path")
		}
		if err = add(strings.TrimSpace(dom.OS.NVRAM.Text), "nvram", "raw"); err != nil {
			return out, err
		}
	}
	nets := map[string]string{}
	bridges := map[string]string{}
	for _, nic := range dom.Devices.Interfaces {
		if nic.Type == "bridge" {
			if nic.Source.Network != "" || nic.Source.Bridge == "" || r.bridge == nil {
				return out, fmt.Errorf("backup bridge requires managed network evidence")
			}
			text, err := r.bridge(nic.Source.Bridge)
			if err != nil {
				return out, err
			}
			name, err := backupBridgeNetwork(nic.Source.Bridge, text)
			if err != nil {
				return out, err
			}
			if prior, ok := nets[name]; ok && prior != text {
				return out, fmt.Errorf("backup managed network changed or aliased")
			}
			nets[name] = text
			bridges[nic.Source.Bridge] = text
			continue
		}
		if nic.Type != "network" || nic.Source.Network == "" || nic.Source.Bridge != "" {
			return out, fmt.Errorf("backup source requires managed networks")
		}
		text, err := r.network(nic.Source.Network)
		if err != nil {
			return out, err
		}
		if prior, ok := nets[nic.Source.Network]; ok && prior != text {
			return out, fmt.Errorf("backup managed network changed or aliased")
		}
		nets[nic.Source.Network] = text
	}
	if len(nets) > 32 {
		return out, fmt.Errorf("backup source network limit exceeded")
	}
	out = executor.BackupSourceObservation{NodeID: vm.NodeID, HostUUID: d.HostUUID, VMID: vm.VmID, UUID: vm.LibvirtUUID, Name: vm.LibvirtName, Version: vm.Version, DataProtected: vm.DataProtected, State: before.State, Persistent: true, Autostart: before.Autostart, AutostartOnce: before.AutostartOnce, DomainXML: before.XML}
	for path := range files {
		out.Files = append(out.Files, files[path])
	}
	sort.Slice(out.Files, func(i, j int) bool { return out.Files[i].SourcePath < out.Files[j].SourcePath })
	for name, text := range nets {
		var n struct {
			XMLName xml.Name `xml:"network"`
			Name    string   `xml:"name"`
		}
		if len(text) > 1<<20 || xml.Unmarshal([]byte(text), &n) != nil || n.Name != name {
			return out, fmt.Errorf("backup source network XML identity mismatch")
		}
		out.Networks = append(out.Networks, executor.BackupSourceNetwork{Name: name, XML: text})
	}
	sort.Slice(out.Networks, func(i, j int) bool { return out.Networks[i].Name < out.Networks[j].Name })
	after, err := r.observe(vm.LibvirtUUID, vm.LibvirtName)
	if err != nil {
		return out, err
	}
	if before != after {
		return out, fmt.Errorf("backup source domain changed during metadata observation")
	}
	for bridge, text := range bridges {
		current, err := r.bridge(bridge)
		if err != nil || current != text {
			return out, fmt.Errorf("backup bridge resolution changed during observation")
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return out, err
	}
	h := sha256.Sum256(raw)
	out.MetadataSHA256 = hex.EncodeToString(h[:])
	return out, nil
}
