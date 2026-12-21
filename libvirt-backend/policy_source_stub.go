//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
)

func observeLocalPolicySource(LocalBackupSource, domain.VmRecord) (policySourceObservation, error) {
	return policySourceObservation{}, fmt.Errorf("native policy observation unavailable")
}

func observeImportedPolicySource(ImportedBackupSource, domain.VmRecord) (policySourceObservation, error) {
	return policySourceObservation{}, fmt.Errorf("native imported policy observation unavailable")
}
