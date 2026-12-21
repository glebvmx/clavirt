//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"libvirt.org/go/libvirt"
)

type nativeCopyNetworkNode struct {
	backend *Backend
	profile CopyNetworkProfile
}

func (n *nativeCopyNetworkNode) Guard() error {
	b, p := n.backend, n.profile
	host, err := b.HostUUID()
	if err != nil || host != p.Source.HostUUID {
		return fmt.Errorf("copy network physical host differs")
	}
	if err = b.ColdMigrateSourceBootGuard(p.UUID); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	peers, _, err := importvm.PeerResources(ctx, importvm.Source{PeerXML: b.ImportPeerXML, PeerChain: importvm.ProbePeerChain}, p.UUID)
	if err != nil {
		return err
	}
	return importvm.Conflicts([]importvm.ResourceRef{{Path: filepath.Join(p.Source.Root, "copy-"+p.UUID+"-disk.qcow2"), Writable: true}, {Path: filepath.Join(p.Source.Root, "copy-"+p.UUID+"-cidata.iso"), Writable: true}}, peers)
}
func (n *nativeCopyNetworkNode) XML() (string, error) { return n.backend.GetImportXML(n.profile.UUID) }
func (n *nativeCopyNetworkNode) NetworkXML(name string) (string, error) {
	return n.backend.ColdMigrateNetworkXML("network", name)
}
func (n *nativeCopyNetworkNode) UpdateNIC(fragment string, guard func() error) error {
	if err := n.Guard(); err != nil {
		return err
	}
	d, err := n.backend.Conn.LookupDomainByUUIDString(n.profile.UUID)
	if err != nil {
		return err
	}
	defer d.Free()
	// The VM fence excludes staff power/configuration. No LIVE flag and no
	// definition replacement: all other devices/resources remain in place.
	if err = guard(); err != nil {
		return err
	}
	return d.UpdateDeviceFlags(fragment, libvirt.DOMAIN_DEVICE_MODIFY_CONFIG)
}
func (b *Backend) NewCopyNetwork(p CopyNetworkProfile) (executor.ConfiguredCopyNetwork, error) {
	return NewConfiguredCopyNetwork(p, &nativeCopyNetworkNode{backend: b, profile: p})
}
