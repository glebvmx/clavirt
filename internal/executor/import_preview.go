package executor

import (
	"context"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
)

// PreviewImport keeps the enrollment allowlist and all production mutation guards.
// This path does not call CreateOperation, PutVM or any host mutation method.
func (e *Executor) PreviewImport(uuid string) (importvm.Preview, error) {
	empty := importvm.Preview{}
	id, err := ParseAllowHostMutateUUID(uuid)
	if err != nil {
		return empty, &policy.Error{Code: domain.CodeUsage, Message: "libvirt_uuid must be a UUID"}
	}
	if e == nil || !e.DenyHostMutate || !e.enrollUUIDAllowed(id) {
		return empty, denyHostMutateErr()
	}
	if e.enrollmentForbidden(id) {
		return empty, denyHostMutateErr()
	}
	if e.ImportSource == nil {
		return empty, &policy.Error{Code: domain.CodePolicyDeny, Message: "import preview not configured"}
	}
	vm, err := e.Store.FindVMByPhysicalUUID(id)
	if err != nil {
		return empty, err
	}
	return e.discoverImport(id, vm)
}

func (e *Executor) discoverImport(id string, vm *domain.VmRecord) (importvm.Preview, error) {
	empty := importvm.Preview{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	source := *e.ImportSource
	if source.Lookup == nil {
		return empty, &policy.Error{Code: domain.CodePolicyDeny, Message: "import lookup not configured"}
	}
	lookup := source.Lookup
	source.Lookup = func(uuid string) (string, string, error) {
		name, state, err := lookup(uuid)
		if err != nil || !e.enrollmentNameAllowed(uuid, name) {
			return "", "", denyHostMutateErr()
		}
		return name, state, nil
	}
	p, err := importvm.Discover(ctx, source, id)
	if err != nil {
		return empty, &policy.Error{Code: domain.CodeUnknownState, Message: err.Error()}
	}
	if !e.enrollmentNameAllowed(id, p.Name) {
		return empty, denyHostMutateErr()
	}
	if vm != nil {
		if vm.LibvirtUUID != id || vm.Name != p.Name {
			return empty, &policy.Error{Code: domain.CodeConflict, Message: "existing VM identity differs"}
		}
		return p.WithExisting(vm.VmID, vm.Version, vm.DataProtected), nil
	}
	return p, nil
}
