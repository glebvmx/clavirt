//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

func (b *Backend) HostUUID() (string, error) {
	return "", fmt.Errorf("migration node identity requires libvirt backend")
}

func ObserveColdMigrateDestination(executor.ColdMigrateDestination, domain.VmRecord, []executor.ColdMigrateNetworkFact, string) (executor.ColdMigrateDestinationObservation, error) {
	return executor.ColdMigrateDestinationObservation{}, fmt.Errorf("remote migration probe requires libvirt backend")
}

func AcquireColdMigratePowerNode(executor.ColdMigrateDestination) (executor.PowerNode, error) {
	return executor.PowerNode{}, fmt.Errorf("node power requires libvirt backend")
}
