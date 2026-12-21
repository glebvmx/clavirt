//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/executor"
)

func OpenColdMigrateUploadNode(executor.ColdMigrateDestination) (executor.ColdMigrateUploadNode, error) {
	return nil, fmt.Errorf("destination upload requires libvirt backend")
}
func OpenColdMigrateCopyNode(executor.ColdMigrateDestination) (executor.ColdMigrateCopyNode, error) {
	return nil, fmt.Errorf("destination copy requires libvirt backend")
}
