//go:build !cgo || !libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
)

func (b *Backend) CheckLocalRestorePeerIsolation(context.Context, string, domain.VmRecord, []string) (importvm.RestoreIsolation, error) {
	return importvm.RestoreIsolation{}, fmt.Errorf("libvirt-backend not linked")
}
