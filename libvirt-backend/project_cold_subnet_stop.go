//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"regexp"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"libvirt.org/go/libvirt"
)

// ColdSubnetStop admits a journaled stop for an observed cold VM after an
// unplanned host stop. The grant is for one VM version and one current boot.
type ColdSubnetStop struct {
	VMID            string `json:"vm_id"`
	UUID            string `json:"vm_uuid"`
	ExpectedVersion int    `json:"expected_version"`
	BootID          string `json:"boot_id"`
}

var coldSubnetVMID = regexp.MustCompile(`^vm-[1-9][0-9]{0,23}$`)

func (n *ProjectNetworkRuntime) ConfigureColdSubnetStop(grant *ColdSubnetStop) error {
	if grant == nil {
		return nil
	}
	uuid, uuidErr := executor.ParseAllowHostMutateUUID(grant.UUID)
	bootID, bootErr := executor.ParseAllowHostMutateUUID(grant.BootID)
	if uuidErr != nil || bootErr != nil || uuid == "" || bootID == "" ||
		uuid != grant.UUID || bootID != grant.BootID || !coldSubnetVMID.MatchString(grant.VMID) || grant.ExpectedVersion < 1 {
		return fmt.Errorf("cold subnet stop requires an exact VM version, UUID and boot ID")
	}
	copy := *grant
	n.coldSubnetStop = &copy
	return nil
}

func (g *ColdSubnetStop) matches(vm domain.VmRecord) bool {
	return g != nil && vm.VmID == g.VMID && vm.Version == g.ExpectedVersion && vm.State == domain.VmActive
}

// Keep the normal API's owner lock, OCC, fencing and power journal. The
// already-stopped domain needs no port update. The ordinary boot restoration
// can activate its previously parked subnet once the journal records stopped.
func (n *ProjectNetworkRuntime) observeColdSubnetStop(ctx context.Context, vm domain.VmRecord) (bool, error) {
	grant := n.coldSubnetStop
	if !grant.matches(vm) {
		return false, nil
	}
	if vm.LibvirtUUID != grant.UUID || vm.SubnetID == "" {
		return true, fmt.Errorf("cold subnet stop VM or subnet binding differs")
	}
	boot, err := n.RecoveryProjectBootID(ctx)
	if err != nil || boot != grant.BootID {
		return true, fmt.Errorf("cold subnet stop host or boot differs: %v", err)
	}
	if err := n.attachmentsForVM(vm.Name).CheckJournalVM(vm); err != nil {
		return true, err
	}
	domains, err := n.backend.Conn.ListAllDomains(libvirt.CONNECT_LIST_DOMAINS_ACTIVE)
	if err != nil {
		return true, err
	}
	for i := range domains {
		domains[i].Free()
	}
	if len(domains) != 0 {
		return true, fmt.Errorf("cold subnet stop requires an isolated host without running guests")
	}
	guest, err := n.backend.Conn.LookupDomainByUUIDString(grant.UUID)
	if err != nil {
		return true, err
	}
	defer guest.Free()
	once, err := guest.GetAutostartOnce()
	if err != nil || once {
		return true, fmt.Errorf("cold subnet stop requires one-shot autostart disabled: %v", err)
	}
	return true, n.observeClosedProjectPort(ctx, vm, true)
}
