//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/executor"
)

func (b *Backend) NewBootPolicy(p BootPolicyProfile) (executor.ConfiguredBootPolicy, error) {
	return nil, fmt.Errorf("native boot policy backend unavailable")
}
