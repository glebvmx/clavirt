package libvirtbackend

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
)

// Validate the complete observed chain against the original protected inventory.
// This reads metadata only: a running guest's bytes are not a stable DATA oracle.
// The receiving disk will be a full independent image, never a shared backing.
func livePrecopySourceCapacity(p livePrecopyPlan, chain []importvm.ImageInfo) (uint64, error) {
	abi, err := executor.InspectLiveMigrationSourceABI(p.SourceXML, p.VM)
	if err != nil {
		return 0, err
	}
	var inventory importvm.Preview
	if json.Unmarshal(p.VM.ImportedInventory, &inventory) != nil || len(inventory.Disks) != 1 {
		return 0, fmt.Errorf("live source disk inventory unavailable")
	}
	disk := inventory.Disks[0]
	if disk.Target != abi.DiskTarget || disk.Device != "disk" || disk.ReadOnly || len(chain) == 0 || len(chain) > 16 || !reflect.DeepEqual(chain, disk.Chain) || chain[0].Filename != abi.DiskPath {
		return 0, fmt.Errorf("live source backing graph changed")
	}
	seen := map[string]bool{}
	for i, image := range chain {
		if !filepath.IsAbs(image.Filename) || filepath.Clean(image.Filename) != image.Filename || image.VirtualSize <= 0 || image.Format != "qcow2" || seen[image.Filename] || image.Filename == p.DestinationDisk {
			return 0, fmt.Errorf("live source backing identity invalid")
		}
		seen[image.Filename] = true
		protected := false
		for _, volume := range p.VM.Volumes {
			if volume.Path == image.Filename && volume.DataProtected {
				protected = true
			}
		}
		if !protected {
			return 0, fmt.Errorf("live source dependency is not protected")
		}
		if i == len(chain)-1 {
			if image.BackingFilename != "" || image.BackingFormat != "" {
				return 0, fmt.Errorf("live backing graph incomplete")
			}
		} else {
			next := image.BackingFilename
			if !filepath.IsAbs(next) {
				next = filepath.Join(filepath.Dir(image.Filename), next)
			}
			if image.BackingFilename == "" || filepath.Clean(next) != chain[i+1].Filename || image.BackingFormat != chain[i+1].Format {
				return 0, fmt.Errorf("live backing graph linkage differs")
			}
		}
	}
	// This profile deliberately supports the observed 20GiB virtual disk. A
	// different VM size needs its own bounded qualification, not an allocation guess.
	const capacity = uint64(20 << 30)
	if chain[0].VirtualSize != int64(capacity) || p.VM.DiskGB != 20 {
		return 0, fmt.Errorf("live disk capacity outside selected profile")
	}
	return capacity, nil
}
