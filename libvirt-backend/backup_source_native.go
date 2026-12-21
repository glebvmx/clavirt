//go:build cgo && libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/store"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

// No Start/Stop/Define/Upload/Delete capability is exposed by this observation.
func (n *coldDefinitionNode) ObserveBackupSource(vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	return collectBackupSource(n.dest, vm, n.backupSourceReader())
}
func (n *coldDefinitionNode) backupSourceReader() backupSourceReader {
	return backupSourceReader{
		observe: n.Observe,
		bridge: func(source string) (string, error) {
			return n.peer.ColdMigrateNetworkXML("bridge", source)
		},
		refresh: func() error { return n.pool.Refresh(0) },
		volume: func(path string) (string, error) {
			v, err := n.pool.LookupStorageVolByName(filepath.Base(path))
			if err != nil {
				return "", err
			}
			defer v.Free()
			actual, err := v.GetPath()
			if err != nil {
				return "", err
			}
			if actual != path {
				return "", fmt.Errorf("backup source volume path mismatch")
			}
			return v.GetXMLDesc(0)
		},
		network: func(name string) (string, error) {
			v, err := n.peer.Conn.LookupNetworkByName(name)
			if err != nil {
				return "", err
			}
			defer v.Free()
			return v.GetXMLDesc(0)
		},
	}
}

// Read the retained original files/networks while the actual domain may already
// reference restored files. This view is NOT a current-domain observation.
// The caller separately checks actual current XML/power/peer state before/after.
func (n *coldDefinitionNode) VerifyRestoreOriginalResources(vm domain.VmRecord, i store.RestoreDefinitionIntent) error {
	return verifyRestoreOriginalResourceView(n.dest, vm, i, n.backupSourceReader())
}
