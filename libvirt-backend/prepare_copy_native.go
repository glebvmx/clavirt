//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"github.com/glebvmx/clavirt/internal/importvm"
)

type nativeCopyNode struct {
	*coldDefinitionNode
	nodeID string
}

// A local restore copy must account for reclaimable Linux cache after file IO.
// Other migration readers retain their existing libvirt free-memory contract.
func (n *nativeCopyNode) CheckRuntime(text string) error {
	return n.peer.checkMigrationRuntimeMemory(text, localCopyAvailableMemory)
}
func (n *nativeCopyNode) NetworkXML(kind, name string) (string, error) {
	return n.peer.ColdMigrateNetworkXML(kind, name)
}
func (n *nativeCopyNode) Source() importvm.Source {
	return importvm.Source{NodeID: n.nodeID, XML: n.peer.GetImportXML, ImageInfo: importvm.ProbeImage, PeerXML: n.peer.ImportPeerXML, PeerChain: importvm.ProbePeerChain, Lookup: func(uuid string) (string, string, error) {
		r, e := n.peer.LookupByUUID(uuid)
		return r.Name, r.State, e
	}}
}
func runNativeCopy(p CopyProfile, method, op string) (importvm.Preview, error) {
	n, err := openLocalBackupReader(p.Source)
	if err != nil {
		return importvm.Preview{}, err
	}
	defer n.Close()
	return runCopyNode(context.Background(), p, method, op, &nativeCopyNode{n.(*nativeLocalBackupReader).node, p.Source.ID})
}
