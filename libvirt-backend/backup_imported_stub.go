//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

func openImportedBackupReader(ImportedBackupSource) (localBackupReader, error) {
	return nil, fmt.Errorf("libvirt-backend not linked")
}
func observeImportedBackupAbort(ImportedBackupSource, domain.VmRecord) (executor.ColdMigrateNodeIdentity, executor.ColdMigrateDefinitionObservation, error) {
	return executor.ColdMigrateNodeIdentity{}, executor.ColdMigrateDefinitionObservation{}, fmt.Errorf("libvirt-backend not linked")
}
