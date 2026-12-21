//go:build cgo && libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

type nativeBootPolicyNode struct {
	backend *Backend
	profile BootPolicyProfile
}

func (n *nativeBootPolicyNode) Observe() (bootPolicyObservation, error) {
	var o bootPolicyObservation
	b, p := n.backend, n.profile
	host, err := b.HostUUID()
	if err != nil {
		return o, err
	}
	text, err := b.GetImportXML(p.UUID)
	if err != nil {
		return o, err
	}
	u, err := b.LookupByUUID(p.UUID)
	if err != nil || !u.Present || u.UUID != p.UUID || u.Name != p.Name {
		return o, fmt.Errorf("boot policy native UUID/name missing or changed")
	}
	byName, err := b.Lookup(p.Name)
	if err != nil || !byName.Present || byName.UUID != p.UUID {
		return o, fmt.Errorf("boot policy native name collision")
	}
	d, err := b.Conn.LookupDomainByUUIDString(p.UUID)
	if err != nil {
		return o, err
	}
	defer d.Free()
	auto, once, err := readMigrationBootFlags(b.Conn.GetLibVersion, d.GetAutostart, d.GetAutostartOnce)
	if err != nil {
		return o, err
	}
	state := domain.VmState("")
	if u.State == "running" {
		state = domain.VmActive
	}
	if u.State == "shutoff" {
		state = domain.VmStopped
	}
	return bootPolicyObservation{HostUUID: host, UUID: u.UUID, Name: u.Name, XMLSHA256: archiveHash([]byte(text)), State: state, Persistent: true, Autostart: auto, AutostartOnce: once}, nil
}
func (n *nativeBootPolicyNode) SetAutostart(value bool) error {
	d, err := n.backend.Conn.LookupDomainByUUIDString(n.profile.UUID)
	if err != nil {
		return err
	}
	defer d.Free()
	// This is the only native mutation exposed by this provider.
	return d.SetAutostart(value)
}
func (b *Backend) NewBootPolicy(p BootPolicyProfile) (executor.ConfiguredBootPolicy, error) {
	return newConfiguredBootPolicy(p, &nativeBootPolicyNode{b, p})
}
