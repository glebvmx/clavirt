//go:build cgo && libvirt

package libvirtbackend

import (
	"github.com/glebvmx/clavirt/internal/executor"
)

// ColdMigrateDefiner returns a production definer: DomainDefineXML only (no start)
// plus name collision lookup. Wire into FilesystemColdMigrateTransport.Definer.
func (b *Backend) ColdMigrateDefiner() *executor.LibvirtColdMigrateDefiner {
	return &executor.LibvirtColdMigrateDefiner{
		DefineXMLOnly: b.DefineXMLOnly,
		LookupName: func(name string) (bool, string, error) {
			lr, err := b.Lookup(name)
			if err != nil {
				return false, "", err
			}
			return lr.Present, lr.UUID, nil
		},
	}
}
