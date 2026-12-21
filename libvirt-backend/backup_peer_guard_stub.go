//go:build !cgo || !libvirt

package libvirtbackend

import (
	"context"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
)

func (b *Backend) CheckLocalBackupReadIsolation(context.Context, string, domain.VmRecord, []importvm.ResourceRef) (importvm.BackupReadIsolation, error) {
	return importvm.BackupReadIsolation{}, fmt.Errorf("libvirt-backend not linked")
}
