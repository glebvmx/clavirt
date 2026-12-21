package provisioner

import (
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
)

type subnetDefinitionDisk struct {
	Kind   string `xml:"type,attr"`
	Device string `xml:"device,attr"`
	Source []struct {
		File      string    `xml:"file,attr"`
		DataStore *struct{} `xml:"dataStore"`
	} `xml:"source"`
	Driver struct {
		Format string `xml:"type,attr"`
	} `xml:"driver"`
	Target struct {
		Device string `xml:"dev,attr"`
		Bus    string `xml:"bus,attr"`
	} `xml:"target"`
	Readonly *struct{} `xml:"readonly"`
}

func (p *LibvirtDisposable) ConfirmSubnetStorageAbsent(vm domain.VmRecord) error {
	if err := validateSafeID("name", vm.Name); err != nil {
		return err
	}
	path, err := p.containPath(p.vmRoot(vm.Name))
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	}
	if err := validateSafeID("generation_id", vm.ActiveGenerationID); err != nil {
		return err
	}
	gen := filepath.Join(path, "generations", vm.ActiveGenerationID)
	data := filepath.Join(path, "data")
	return filepath.WalkDir(path, func(current string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() || (current != path && current != filepath.Dir(gen) &&
			current != gen && current != data) {
			return fmt.Errorf("original subnet VM has retained storage")
		}
		return nil
	})
}

// ObserveSubnetDefinition checks the preassigned UUID and exact file-backed
// devices of the original generation. It performs no provisioning writes.
// The executor separately proves the persistent, stopped and disconnected VM.
func (p *LibvirtDisposable) ObserveSubnetDefinition(vm domain.VmRecord, dataDiskGB int) (Result, error) {
	if p.Ops == nil || vm.SubnetID == "" || vm.State != domain.VmStopped || dataDiskGB < 0 ||
		validateSafeID("name", vm.Name) != nil || validateSafeID("generation_id", vm.ActiveGenerationID) != nil || validateUUID(vm.LibvirtUUID) != nil {
		return Result{}, fmt.Errorf("invalid original subnet definition identity")
	}
	if err := p.attachmentsForVM(vm.Name).CheckJournalVM(vm); err != nil {
		return Result{}, err
	}
	uuid, found, err := p.Ops.LookupUUID(vm.Name)
	if err != nil || !found || uuid != vm.LibvirtUUID {
		return Result{}, fmt.Errorf("original subnet domain UUID unavailable")
	}
	raw, found, err := p.Ops.GetXML(vm.Name)
	if err != nil || !found || len(raw) > 1<<20 {
		return Result{}, fmt.Errorf("original subnet definition XML unavailable")
	}
	var doc struct {
		Name string                 `xml:"name"`
		UUID string                 `xml:"uuid"`
		Disk []subnetDefinitionDisk `xml:"devices>disk"`
	}
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil || doc.Name != vm.Name || doc.UUID != uuid {
		return Result{}, fmt.Errorf("original subnet definition XML identity differs")
	}
	primary, err := p.attachmentsForVM(vm.Name).PrimaryXML(vm.Name, raw, false)
	if err != nil {
		return Result{}, err
	}
	hardware, err := ParseDomainHardware(primary)
	if err != nil || hardware.NetworkName != vm.NetworkName || hardware.MemoryMB != vm.MemoryMB || hardware.VCPUs != vm.VCPUs {
		return Result{}, fmt.Errorf("original subnet definition hardware differs")
	}
	type disk struct {
		path, device, format, bus, receipt string
		readonly                           bool
	}
	want := map[string]disk{
		"vda": {p.osPath(vm.Name, vm.ActiveGenerationID), "disk", "qcow2", "virtio", "disk", false},
		"sda": {p.seedPathGen(vm.Name, vm.ActiveGenerationID), "cdrom", "raw", "sata", "seed", true},
	}
	if dataDiskGB != 0 {
		want["vdb"] = disk{p.dataPath(vm.Name, "data"), "disk", "qcow2", "virtio", "data", false}
	}
	if len(doc.Disk) != len(want) {
		return Result{}, fmt.Errorf("original subnet disk count differs")
	}
	details := map[string]any{"uuid": uuid, "generation_id": vm.ActiveGenerationID}
	for _, actual := range doc.Disk {
		expected, ok := want[actual.Target.Device]
		if !ok || actual.Kind != "file" || actual.Device != expected.device || actual.Driver.Format != expected.format ||
			actual.Target.Bus != expected.bus || (actual.Readonly != nil) != expected.readonly || len(actual.Source) != 1 {
			return Result{}, fmt.Errorf("original subnet disk role differs")
		}
		path, err := p.containPath(expected.path)
		if err != nil || actual.Source[0].File != path {
			return Result{}, fmt.Errorf("original subnet disk path differs")
		}
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return Result{}, fmt.Errorf("original subnet disk unavailable")
		}
		details[expected.receipt] = path
		delete(want, actual.Target.Device)
	}
	again, found, err := p.Ops.GetXML(vm.Name)
	if err != nil || !found || raw != again {
		return Result{}, fmt.Errorf("original subnet domain changed during observation")
	}
	return Result{Name: vm.Name, OK: true, Details: details}, nil
}
