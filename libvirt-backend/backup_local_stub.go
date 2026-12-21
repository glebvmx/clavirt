//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

func openLocalBackupReader(LocalBackupSource) (localBackupReader, error) {
	return nil, fmt.Errorf("local backup reader requires native libvirt")
}

func observeLocalBackupAbort(LocalBackupSource, domain.VmRecord) (executor.ColdMigrateNodeIdentity, executor.ColdMigrateDefinitionObservation, error) {
	return executor.ColdMigrateNodeIdentity{}, executor.ColdMigrateDefinitionObservation{}, fmt.Errorf("local backup abort requires native libvirt")
}
