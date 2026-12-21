package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
)

type ImportSpec struct {
	UUID            string `json:"libvirt_uuid"`
	NodeID          string `json:"node_id"`
	Fingerprint     string `json:"preview_fingerprint"`
	ExpectedVersion int    `json:"expected_version"`
	ClientToken     string `json:"-"`
}

var importHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (e *Executor) ImportVM(spec ImportSpec) (domain.Operation, domain.VmRecord, error) {
	var zero domain.Operation
	var empty domain.VmRecord
	id, err := ParseAllowHostMutateUUID(spec.UUID)
	if err != nil || spec.ExpectedVersion < 0 || !importHash.MatchString(spec.Fingerprint) || strings.TrimSpace(spec.ClientToken) == "" || len(spec.ClientToken) > 256 {
		return zero, empty, &policy.Error{Code: domain.CodeUsage, Message: "invalid import intent"}
	}
	spec.UUID = id
	if e == nil || !e.DenyHostMutate || !e.enrollUUIDAllowed(id) {
		return zero, empty, denyHostMutateErr()
	}
	if e.enrollmentForbidden(id) {
		return zero, empty, denyHostMutateErr()
	}
	if e.ImportSource == nil || spec.NodeID == "" || spec.NodeID != e.ImportSource.NodeID {
		return zero, empty, &policy.Error{Code: domain.CodePolicyDeny, Message: "import node unavailable or mismatched"}
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return zero, empty, err
	}
	vm, op, err := e.Store.CommitImport(id, spec.ClientToken, string(payload), spec.ExpectedVersion, func(current *domain.VmRecord, others []domain.VmRecord) (domain.VmRecord, error) {
		var vm domain.VmRecord
		if current != nil {
			if current.NodeID != "" && current.NodeID != spec.NodeID {
				return vm, &policy.Error{Code: domain.CodeConflict, Message: "VM belongs to a different node"}
			}
			if len(current.ImportedInventory) == 0 && (len(current.Volumes) > 0 || len(current.Generations) > 0 || current.ActiveGenerationID != "") {
				return vm, &policy.Error{Code: domain.CodePolicyDeny, Message: "platform-owned resources require a dedicated transition"}
			}
			vm = *current
		} else {
			vm = domain.VmRecord{VmID: id, LibvirtUUID: id, DataProtected: true, Volumes: []domain.Volume{}, Generations: []domain.Generation{}}
		}
		p, err := e.discoverImport(id, current)
		if err != nil {
			return vm, err
		}
		if !p.Supported {
			return vm, &policy.Error{Code: domain.CodePolicyDeny, Message: "unsupported import resources", Details: map[string]any{"reasons": p.Unsupported}}
		}
		if p.Fingerprint != spec.Fingerprint {
			return vm, &policy.Error{Code: domain.CodeConflict, Message: "preview stale; discover again"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		peers, macs, err := importvm.PeerResources(ctx, *e.ImportSource, id)
		if err != nil {
			return vm, &policy.Error{Code: domain.CodeUnknownState, Message: err.Error()}
		}
		if err = importvm.Conflicts(p.ResourceRefs(), peers); err != nil {
			return vm, &policy.Error{Code: domain.CodeConflict, Message: err.Error()}
		}
		for _, nic := range p.NICs {
			for _, mac := range macs {
				if mac != "" && strings.EqualFold(mac, nic.MAC) {
					return vm, &policy.Error{Code: domain.CodeConflict, Message: "MAC referenced by another VM"}
				}
			}
		}
		for _, other := range others {
			if other.VmID == vm.VmID {
				continue
			}
			foreign := []importvm.ResourceRef{}
			if len(other.ImportedInventory) > 0 && other.State != domain.VmDestroyed {
				var inv importvm.Preview
				if json.Unmarshal(other.ImportedInventory, &inv) != nil || inv.NodeID == "" {
					return vm, &policy.Error{Code: domain.CodeUnknownState, Message: "foreign imported inventory unreadable"}
				}
				if inv.NodeID == p.NodeID {
					foreign = inv.ResourceRefs()
				}
			} else if other.State != domain.VmDestroyed && (other.NodeID == "" || other.NodeID == p.NodeID) {
				for _, v := range other.Volumes {
					foreign = append(foreign, importvm.ResourceRef{Path: v.Path, Writable: v.Kind != "base" && v.Kind != "seed"})
				}
			}
			// Retained migration DATA is reserved on its original node even
			// after ownership moved, or the current VM became terminal.
			for _, raw := range other.RetainedImportInventories {
				var inv importvm.Preview
				if json.Unmarshal(raw, &inv) != nil || inv.NodeID == "" {
					return vm, &policy.Error{Code: domain.CodeUnknownState, Message: "retained migration inventory unreadable"}
				}
				if inv.NodeID == p.NodeID {
					foreign = append(foreign, inv.ResourceRefs()...)
				}
			}
			if err = importvm.Conflicts(p.ResourceRefs(), foreign); err != nil {
				return vm, &policy.Error{Code: domain.CodeConflict, Message: err.Error()}
			}
		}
		// Repeat source observation after peer/alias checks, while the DB writer lock
		// still excludes every platform claim; root/libvirt bypass is outside scope.
		final, err := e.discoverImport(id, current)
		if err != nil {
			return vm, err
		}
		if final.Fingerprint != p.Fingerprint {
			return vm, &policy.Error{Code: domain.CodeConflict, Message: "source changed before import commit"}
		}
		raw, err := json.Marshal(p)
		if err != nil {
			return vm, err
		}
		vm.NodeID = p.NodeID
		vm.Name = p.Name
		vm.LibvirtName = p.Name
		vm.LibvirtUUID = p.UUID
		vm.State = domain.VmStopped
		vm.ImportedInventory = raw
		var virtual uint64
		for _, disk := range p.Disks {
			if disk.Device == "disk" && len(disk.Chain) > 0 {
				size := uint64(disk.Chain[0].VirtualSize)
				if virtual > uint64(1<<63-1)-size {
					return vm, &policy.Error{Code: domain.CodePolicyDeny, Message: "import disk capacity overflow"}
				}
				virtual += size
			}
		}
		vm.DiskGB = int((virtual + (1 << 30) - 1) / (1 << 30))
		vm.MemoryMB = int(p.Hardware.MemoryKiB / 1024)
		vm.VCPUs = int(p.Hardware.VCPUs)
		if len(p.NICs) == 1 {
			vm.Mac = p.NICs[0].MAC
			vm.NetworkName = p.NICs[0].Source
		}
		vm.Volumes = []domain.Volume{}
		for i, f := range p.Files {
			vm.Volumes = append(vm.Volumes, domain.Volume{VolumeID: fmt.Sprintf("import-%d", i), Path: f.Path, Kind: "external", DataProtected: true})
		}
		return vm, nil
	})
	return op, vm, err
}
