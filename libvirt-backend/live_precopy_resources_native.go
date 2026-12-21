//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"libvirt.org/go/libvirt"
)

// Read-only part of the native qualifier. Reuses the cold profile's CPU/machine,
// free-memory/MAC, active-network and backing-discovery checks. It neither creates
// a receiving image nor qualifies TLS/AppArmor/inactive-peer process exclusion.
// In particular this is NOT a livePrecopyQualifier or an execution grant.
func (n *nativePrecopySession) checkResources(ctx context.Context) (uint64, error) {
	p := n.plan
	if _, err := p.call(); err != nil {
		return 0, err
	}
	observation, err := n.Observe()
	if err != nil {
		return 0, err
	}
	if err = p.validateObservation(observation); err != nil {
		return 0, err
	}
	if err = n.destination.checkMigrationRuntime(p.SourceXML); err != nil {
		return 0, err
	}
	networks, err := executor.CollectColdMigrateNetworks(p.SourceXML, n.source.ColdMigrateNetworkXML)
	if err != nil {
		return 0, err
	}
	if err = executor.CheckColdMigrateNetworks(networks, n.destination.ColdMigrateNetworkXML); err != nil {
		return 0, err
	}
	abi, err := executor.InspectLiveMigrationSourceABI(p.SourceXML, p.VM)
	if err != nil {
		return 0, err
	}
	chain, err := importvm.ProbePeerChain(ctx, abi.DiskPath, "qcow2")
	if err != nil {
		return 0, err
	}
	capacity, err := livePrecopySourceCapacity(p, chain)
	if err != nil {
		return 0, err
	}
	refs := make([]importvm.ResourceRef, len(chain))
	for i, image := range chain {
		refs[i] = importvm.ResourceRef{Path: image.Filename, Writable: i == 0}
	}
	if _, err = importvm.CheckBackupReadIsolation(ctx, importvm.Source{PeerXML: n.source.ImportPeerXML, PeerChain: importvm.ProbePeerChain}, p.VM.LibvirtUUID, p.VM.LibvirtName, refs); err != nil {
		return 0, err
	}
	pool, err := n.destination.Conn.LookupStoragePoolByName(p.Nodes.Destination.StoragePool)
	if err != nil {
		return 0, err
	}
	defer pool.Free()
	text, err := pool.GetXMLDesc(0)
	if err != nil {
		return 0, err
	}
	var spec struct {
		Type string `xml:"type,attr"`
		Path string `xml:"target>path"`
	}
	if xml.Unmarshal([]byte(text), &spec) != nil || spec.Type != "dir" || strings.TrimSpace(spec.Path) != p.Nodes.Destination.StorageRoot {
		return 0, fmt.Errorf("live destination directory pool differs")
	}
	// Refresh metadata only, never create/overwrite/upload/delete a volume.
	if err = pool.Refresh(0); err != nil {
		return 0, err
	}
	info, err := pool.GetInfo()
	if err != nil || info.State != libvirt.STORAGE_POOL_RUNNING || info.Available < capacity+(1<<30) {
		return 0, fmt.Errorf("live destination lacks full disk capacity plus metadata headroom")
	}
	names, err := pool.ListStorageVolumes()
	if err != nil {
		return 0, err
	}
	for _, name := range names {
		if name == filepath.Base(p.DestinationDisk) && n.receiving == nil {
			return 0, fmt.Errorf("live receiving namespace already exists; reconcile original attempt")
		}
	}
	if n.receiving != nil {
		if n.receiving.path != p.DestinationDisk || n.receiving.node == nil {
			return 0, fmt.Errorf("live receiving ownership differs")
		}
		if err = n.receiving.node.VerifyFile(filepath.Base(p.DestinationDisk), n.receiving.bytes, n.receiving.digest); err != nil {
			return 0, fmt.Errorf("live original empty receiving image changed")
		}
	}
	// A name not yet in this pool may still be referenced by a retained domain.
	peers, err := n.destination.ImportPeerXML()
	if err != nil {
		return 0, err
	}
	for _, text := range peers {
		var peer struct {
			Disks []struct {
				Source struct {
					File string `xml:"file,attr"`
				} `xml:"source"`
			} `xml:"devices>disk"`
		}
		if xml.Unmarshal([]byte(text), &peer) != nil {
			return 0, fmt.Errorf("live destination disk references unavailable")
		}
		for _, disk := range peer.Disks {
			if disk.Source.File == p.DestinationDisk {
				return 0, fmt.Errorf("live receiving path referenced by retained domain")
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return 0, err
	}
	if err = p.fresh(); err != nil {
		return 0, err
	}
	final, err := n.Observe()
	if err != nil {
		return 0, err
	}
	if err = p.validateObservation(final); err != nil {
		return 0, err
	}
	return capacity, nil
}
