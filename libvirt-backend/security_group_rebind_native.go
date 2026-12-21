//go:build cgo && libvirt && linux

package libvirtbackend

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

func (r *SGPortReader) CheckSecurityGroupRebind(ctx context.Context, vm domain.VmRecord, old, current securitygroup.Binding) error {
	if r == nil {
		return fmt.Errorf("native rebind reader missing")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return checkSGRebind(ctx, vm, old, current, r.core.LinkSnapshot, func(tap string) error {
		_, err := os.Lstat(filepath.Join("/sys/class/net", tap))
		if !os.IsNotExist(err) {
			return fmt.Errorf("old TAP must be absent before closed rebind")
		}
		return nil
	})
}
