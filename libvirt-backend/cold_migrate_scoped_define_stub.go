//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/executor"
)

func OpenColdMigrateDefinitionNode(executor.ColdMigrateDestination) (executor.ColdMigrateDefinitionNode, error) {
	return nil, fmt.Errorf("scoped destination definition requires libvirt backend")
}
