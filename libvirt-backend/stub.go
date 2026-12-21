//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/host"
)

// Backend is a placeholder when built without cgo+libvirt tags.
type Backend struct{}

func Open(uri string) (*Backend, error) {
	return nil, fmt.Errorf("libvirt-backend requires CGO_ENABLED=1 and -tags libvirt (built offline against pinned libvirt-dev)")
}

func OpenReadOnly(uri string) (*Backend, error) {
	return Open(uri)
}

func (b *Backend) Close() error { return nil }

func (b *Backend) Lookup(name string) (host.LookupResult, error) {
	return host.LookupResult{}, fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) LookupByUUID(uuid string) (host.LookupResult, error) {
	return host.LookupResult{}, fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) OpenMutate(name, expectUUID string) (host.MutateHandle, error) {
	return host.MutateHandle{}, fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) Create(h host.MutateHandle) error { return fmt.Errorf("libvirt-backend not linked") }
func (b *Backend) Shutdown(h host.MutateHandle) error {
	return fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) Destroy(h host.MutateHandle) error { return fmt.Errorf("libvirt-backend not linked") }
func (b *Backend) Undefine(h host.MutateHandle) error {
	return fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) UndefineEraseNVRAM(h host.MutateHandle) error {
	return fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) GetXMLDesc(name string) (string, error) {
	return b.GetInactiveXMLDesc(name)
}
func (b *Backend) GetInactiveXMLDesc(name string) (string, error) {
	return "", fmt.Errorf("libvirt-backend not linked")
}

// DefineXMLOnly is provided in cold_migrate_define_stub.go for !cgo builds.
func (b *Backend) DefineAndStart(xml string) (string, error) {
	return "", fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) LookupUUID(name string) (string, bool, error) {
	return "", false, fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) UndefineKeepStorage(name string) (string, error) {
	return "", fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) DiskSources(name string) ([]string, bool, error) {
	return nil, false, fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) ListNames() ([]string, error) {
	return nil, fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) NVRAMPath(name string) (string, bool, error) {
	return "", false, fmt.Errorf("libvirt-backend not linked")
}
func (b *Backend) GetXML(name string) (string, bool, error) {
	return "", false, fmt.Errorf("libvirt-backend not linked")
}

func (b *Backend) GetImportXML(uuid string) (string, error) {
	return "", fmt.Errorf("persistent import XML requires libvirt backend")
}

func (b *Backend) ImportPeerXML() ([]string, error) {
	return nil, fmt.Errorf("peer XML requires libvirt backend")
}
