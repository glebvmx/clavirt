package executor

import (
	"context"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
)

// PreviewProjectTransfer captures the stopped source definition and file
// inventory. It creates no fence and must be repeated at transfer admission.
func (e *Executor) PreviewProjectTransfer(ctx context.Context, id, uuid string, version int) (importvm.Preview, error) {
	var out importvm.Preview
	empty := func(code domain.Code, msg string) (importvm.Preview, error) {
		return out, &policy.Error{Code: code, Message: msg}
	}
	if !e.Store.ProjectScoped() || e.ImportSource == nil || e.ProjectTransferLookup == nil {
		return empty(domain.CodePolicyDeny, "native project transfer inspection unavailable")
	}
	current := func() (domain.VmRecord, error) {
		vm, err := e.Store.GetVM(id)
		if err != nil {
			return vm, err
		}
		if vm.Version != version || vm.LibvirtUUID != uuid || vm.State != domain.VmStopped {
			return vm, &policy.Error{Code: domain.CodeConflict, Message: "source must match the stopped VM UUID and version"}
		}
		fence, err := e.Store.FencingOpID(id)
		if err != nil {
			return vm, err
		}
		if fence != "" {
			return vm, &policy.Error{Code: domain.CodeConflict, Message: "source VM is fenced"}
		}
		ops, err := e.Store.ListIncompleteOperations()
		if err != nil {
			return vm, err
		}
		for _, op := range ops {
			if op.VmID == id {
				return vm, &policy.Error{Code: domain.CodeConflict, Message: "source VM has an incomplete operation"}
			}
		}
		return vm, nil
	}
	vm, err := current()
	if err != nil {
		return out, err
	}
	source := *e.ImportSource
	source.Lookup = e.ProjectTransferLookup
	source.AllowAdoptionResources = true
	source.AllowMachinePartition = true
	source.AllowManagedRNG = true
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	preview, err := importvm.Discover(ctx, source, uuid)
	if err != nil || ctx.Err() != nil || preview.Name != ColdMigrateDomainName(vm) || preview.State != "shutoff" {
		return empty(domain.CodeUnknownState, "stopped native source could not be verified")
	}
	fresh, err := current()
	if err != nil {
		return out, err
	}
	if !reflect.DeepEqual(vm, fresh) {
		return empty(domain.CodeConflict, "source journal changed during observation")
	}
	// Every defined writable top disk must be owned by this VM. The discovery
	// receipt preserves the rest of each backing chain separately.
	if preview.Supported {
		expected := make(map[string]struct{})
		systemDisk := false
		for _, volume := range vm.Volumes {
			system := volume.Kind == "generation" && volume.VolumeID == vm.ActiveGenerationID+"-os"
			if !system && volume.Kind != "data" {
				continue
			}
			_, duplicate := expected[volume.Path]
			if duplicate || volume.Path == "" || volume.OwnerVmID != id ||
				(!system && volume.DataProtected != vm.DataProtected) {
				return empty(domain.CodeOwnership, "invalid journal disk ownership")
			}
			systemDisk = systemDisk || system
			expected[volume.Path] = struct{}{}
		}
		for _, disk := range preview.Disks {
			if disk.Empty || disk.ReadOnly {
				continue
			}
			if len(disk.Chain) == 0 {
				return empty(domain.CodeOwnership, "writable native disk has no image chain")
			}
			path := disk.Chain[0].Filename
			if _, owned := expected[path]; !owned {
				return empty(domain.CodeOwnership, "writable native disk differs from journal ownership")
			}
			delete(expected, path)
		}
		if !systemDisk || len(expected) != 0 {
			return empty(domain.CodeOwnership, "journalled DATA or active system disk absent from native definition")
		}
	}
	return preview.WithExisting(id, version, vm.DataProtected), nil
}
