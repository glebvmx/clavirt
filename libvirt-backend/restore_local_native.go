//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"io"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type nativeLocalRestoreNode struct {
	*coldDefinitionNode
	source LocalBackupSource
}

func openLocalRestoreNode(s LocalBackupSource) (localRestoreNativeNode, error) {
	// Same physical host, canonical private root, persistent dir pool and
	// qemu:///system guards as the qualified local current-owner collector.
	n, err := openLocalBackupReader(s)
	if err != nil {
		return nil, err
	}
	return &nativeLocalRestoreNode{n.(*nativeLocalBackupReader).node, s}, nil
}
func (n *nativeLocalRestoreNode) ObserveBackupSource(vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	if err := n.source.bind(vm); err != nil {
		return executor.BackupSourceObservation{}, err
	}
	return collectBackupSourceMetadata(n.source.metadata(), vm, n.backupSourceReader())
}
func (n *nativeLocalRestoreNode) UploadFresh(ctx context.Context, vm, ns string, f executor.ColdMigrateTransferredFile, data io.Reader) error {
	return (&coldUploadNode{node: n.coldDefinitionNode}).UploadFresh(ctx, vm, ns, f, data)
}
func (n *nativeLocalRestoreNode) VerifyRestoreOriginalResources(vm domain.VmRecord, i store.RestoreDefinitionIntent) error {
	if err := n.source.bind(vm); err != nil {
		return err
	}
	return verifyRestoreOriginalResourceViewBound(n.source.metadata(), vm, i, n.backupSourceReader())
}
