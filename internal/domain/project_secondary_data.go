package domain

import "regexp"

// ProjectSecondaryData reserves a disk on one explicitly approved host mount.
// The owner pins it in its immutable project policy.
type ProjectSecondaryData struct {
	VMID        string `json:"vm_id"`
	VMName      string `json:"vm_name"`
	UUID        string `json:"vm_uuid"`
	Dataset     string `json:"dataset"`
	PoolGUID    string `json:"pool_guid"`
	DatasetGUID string `json:"dataset_guid"`
	SizeGB      int    `json:"size_gb"`
}

const (
	SecondaryDataCreate  = "create-secondary"
	SecondaryDataID      = "data-ssd"
	SecondaryDataSerial  = "clavirt-agent-ssd"
	SecondaryDataProfile = "project-ssd-data-v1"
)

var secondaryVMID = regexp.MustCompile(`^vm-[0-9]{10,24}$`)
var secondaryVMName = regexp.MustCompile(`^p-[a-z0-9-]+--[a-z0-9-]+$`)
var secondaryUUID = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var secondaryDataset = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]*(/[a-zA-Z0-9_.-]+)+$`)
var secondaryGUID = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

func (p ProjectSecondaryData) Valid() bool {
	return secondaryVMID.MatchString(p.VMID) && len(p.VMName) <= 63 && secondaryVMName.MatchString(p.VMName) &&
		secondaryUUID.MatchString(p.UUID) && len(p.Dataset) <= 127 && secondaryDataset.MatchString(p.Dataset) &&
		secondaryGUID.MatchString(p.PoolGUID) && secondaryGUID.MatchString(p.DatasetGUID) &&
		p.SizeGB > 0 && p.SizeGB <= 1<<20
}

func (p ProjectSecondaryData) Matches(vm VmRecord) bool {
	return vm.VmID == p.VMID && vm.Name == p.VMName && vm.LibvirtUUID == p.UUID
}
