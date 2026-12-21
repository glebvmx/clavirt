//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/executor"
)

func (b *Backend) DefineXMLOnly(xml string) (string, error) {
	return "", fmt.Errorf("libvirt-backend not linked")
}

func (b *Backend) ColdMigrateDefiner() *executor.LibvirtColdMigrateDefiner {
	return &executor.LibvirtColdMigrateDefiner{
		DefineXMLOnly: b.DefineXMLOnly,
		LookupName: func(name string) (bool, string, error) {
			return false, "", fmt.Errorf("libvirt-backend not linked")
		},
	}
}
