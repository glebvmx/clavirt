package domain

import (
	"crypto/sha256"
	"fmt"
	"sort"
)

func HostShutdownOperationToken(authority, bootID, vmID, phase string) string {
	hash := sha256.Sum256([]byte(bootID + "\x00" + vmID + "\x00" + phase))
	return fmt.Sprintf("u01:%s:host_shutdown:%x", authority, hash)
}

// HostShutdownFileIdentity records a file identity without hashing guest DATA.
type HostShutdownFileIdentity struct {
	VolumeID       string `json:"volume_id"`
	Path           string `json:"path"`
	Device         uint64 `json:"device"`
	ZFSPoolGUID    uint64 `json:"zfs_pool_guid,omitempty"`
	ZFSDatasetGUID uint64 `json:"zfs_dataset_guid,omitempty"`
	Inode          uint64 `json:"inode"`
	UID            uint32 `json:"uid"`
	GID            uint32 `json:"gid"`
	Mode           uint32 `json:"mode"`
}

type HostShutdownDomainProof struct {
	VMID      string                     `json:"vm_id"`
	UUID      string                     `json:"uuid"`
	BootID    string                     `json:"boot_id"`
	XMLSHA256 string                     `json:"inactive_xml_sha256"`
	Tap       string                     `json:"tap,omitempty"`
	Protected []HostShutdownFileIdentity `json:"protected_files"`
}

// ForBoot prepares a checkpoint copy for comparison with a fresh observation. ZFS
// assigns device numbers at import. Only a matching pool and dataset may
// supply a new device number across boots. All other fields stay pinned.
func (p HostShutdownDomainProof) ForBoot(now HostShutdownDomainProof) HostShutdownDomainProof {
	if p.BootID == "" || now.BootID == "" || p.BootID == now.BootID || len(p.Protected) == 0 || len(p.Protected) != len(now.Protected) {
		return p
	}
	p.Protected = append([]HostShutdownFileIdentity(nil), p.Protected...)
	for i, old := range p.Protected {
		file := now.Protected[i]
		// A pre-GUID checkpoint still requires the exact original device.
		if old.ZFSPoolGUID == 0 && old.ZFSDatasetGUID == 0 && old.Device == file.Device {
			p.Protected[i].ZFSPoolGUID = file.ZFSPoolGUID
			p.Protected[i].ZFSDatasetGUID = file.ZFSDatasetGUID
			continue
		}
		if old.ZFSPoolGUID != 0 && old.ZFSDatasetGUID != 0 &&
			old.ZFSPoolGUID == file.ZFSPoolGUID && old.ZFSDatasetGUID == file.ZFSDatasetGUID {
			p.Protected[i].Device = file.Device
		}
	}
	return p
}

// OrderHostShutdownVMs orders VMs that were active when shutdown began.
// Configured dependencies on stopped VMs are retained without starting them.
func OrderHostShutdownVMs(vms []VmRecord, dependencies map[string][]string) ([]VmRecord, error) {
	known := make(map[string]VmRecord, len(vms))
	active := make(map[string]VmRecord)
	for _, vm := range vms {
		if vm.VmID == "" {
			return nil, fmt.Errorf("VM ID unavailable")
		}
		if _, exists := known[vm.VmID]; exists {
			return nil, fmt.Errorf("duplicate VM ID")
		}
		known[vm.VmID] = vm
		if vm.State == VmActive {
			active[vm.VmID] = vm
		}
	}
	inDegree := make(map[string]int, len(active))
	consumers := make(map[string][]string, len(active))
	for id, deps := range dependencies {
		if _, exists := known[id]; !exists {
			return nil, fmt.Errorf("host shutdown graph contains unknown VM %s", id)
		}
		seen := make(map[string]bool)
		for _, dependency := range deps {
			if _, exists := known[dependency]; !exists || dependency == id || seen[dependency] {
				return nil, fmt.Errorf("host shutdown dependency for %s is invalid", id)
			}
			seen[dependency] = true
			_, consumerActive := active[id]
			_, dependencyActive := active[dependency]
			if consumerActive && dependencyActive {
				inDegree[id]++
				consumers[dependency] = append(consumers[dependency], id)
			}
		}
	}
	var ready []string
	for id := range active {
		if inDegree[id] == 0 {
			ready = append(ready, id)
		}
	}
	var ordered []VmRecord
	for len(ready) != 0 {
		sort.Strings(ready)
		id := ready[0]
		ready = ready[1:]
		ordered = append(ordered, active[id])
		for _, consumer := range consumers[id] {
			inDegree[consumer]--
			if inDegree[consumer] == 0 {
				ready = append(ready, consumer)
			}
		}
	}
	if len(ordered) != len(active) {
		return nil, fmt.Errorf("host shutdown dependency graph contains a cycle")
	}
	return ordered, nil
}
