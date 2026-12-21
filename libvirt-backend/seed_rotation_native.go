//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"time"
)

func (b *Backend) NewSeedRotation(p SeedRotationProfile) (executor.ConfiguredSeedRotation, error) {
	return NewSeedRotation(p, func() error {
		id, e := b.HostUUID()
		if e != nil {
			return e
		}
		if id != p.Source.HostUUID {
			return fmt.Errorf("seed physical host differs")
		}
		if e = b.ColdMigrateSourceBootGuard(p.UUID); e != nil {
			return e
		}
		raw, e := b.GetImportXML(p.UUID)
		if e != nil {
			return e
		}
		if e = p.checkXML(raw); e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		peers, _, e := importvm.PeerResources(ctx, importvm.Source{PeerXML: b.ImportPeerXML, PeerChain: importvm.ProbePeerChain}, p.UUID)
		if e != nil {
			return e
		}
		return importvm.Conflicts([]importvm.ResourceRef{{Path: p.Path, Writable: true}}, peers)
	})
}
