package executor

import "github.com/glebvmx/clavirt/internal/store"

// Refuse before looking up a VM/operation when there is no migration grant.
// The scoped exception cannot enable the legacy offline transport.
func (e *Executor) denyIfColdMigrate() error {
	if e.DenyHostMutate && (len(e.AllowColdMigrateUUID) == 0 || e.ColdMigrateNodes == nil) {
		return denyHostMutateErr()
	}
	return nil
}

func (e *Executor) denyIfColdMigrateVM(vmID, boundUUID string) error {
	if err := e.denyIfColdMigrate(); err != nil {
		return err
	}
	if !e.DenyHostMutate {
		return nil
	}
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return err
	}
	id, err := ParseAllowHostMutateUUID(vm.LibvirtUUID)
	if err != nil || (boundUUID != "" && boundUUID != vm.LibvirtUUID) {
		return denyHostMutateErr()
	}
	if _, allowed := e.AllowColdMigrateUUID[id]; !allowed {
		return denyHostMutateErr()
	}
	return nil
}

func (e *Executor) authorizedMigrationBinding(opID string) (store.MigrationBinding, error) {
	if err := e.denyIfColdMigrate(); err != nil {
		return store.MigrationBinding{}, err
	}
	b, err := e.Store.MigrationBinding(opID)
	if err != nil {
		return b, err
	}
	return b, e.denyIfColdMigrateVM(b.VmID, b.LibvirtUUID)
}
