package libvirtbackend

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

type workerLocalArchiveSource struct {
	worker ColdMigrationWorkerConfig
	source LocalBackupSource
}

func (s workerLocalArchiveSource) observe(ctx context.Context, vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	return s.worker.ObserveLocalBackupSource(ctx, s.source, vm)
}
func (s workerLocalArchiveSource) download(ctx context.Context, vm domain.VmRecord, o executor.BackupSourceObservation, path string, w io.Writer) (BackupSourceReadReceipt, error) {
	return s.worker.DownloadLocalBackupSource(ctx, s.source, vm, o, path, w)
}

// NewLocalColdBackupCollector captures a local immutable archive of the local
// owner. Both source and archive truthfully name this physical host; this is
// not an independent failure domain. Caller supplies the observed local host,
// explicit UUID grant, journal fence and continuous executor lease.
func NewLocalColdBackupCollector(source LocalBackupSource, observed executor.ColdMigrateNodeIdentity, root string, worker ColdMigrationWorkerConfig) (executor.ColdBackupCollector, error) {
	if err := source.Validate(); err != nil {
		return nil, err
	}
	if observed != source.ColdMigrateNodeIdentity {
		return nil, fmt.Errorf("local archive/source differ from observed owner host")
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	target := store.BackupTarget{Schema: 1, NodeID: observed.ID, HostUUID: observed.HostUUID, Root: root}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if root == source.Root || strings.HasPrefix(root, source.Root+"/") || strings.HasPrefix(source.Root, root+"/") {
		return nil, fmt.Errorf("local archive and DATA roots overlap")
	}
	c := &backupArchiveCollector{node: source.metadata(), local: &source, target: target, source: workerLocalArchiveSource{worker, source}, probe: importvm.ProbeImage}
	if _, err := c.Target(context.Background()); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *backupArchiveCollector) bindSource(vm domain.VmRecord) error {
	if c.imported != nil {
		if c.local != nil || c.node != c.imported.metadata() {
			return fmt.Errorf("imported source configuration changed or mixed")
		}
		_, err := c.imported.inventory(vm)
		return err
	}
	if c.local != nil {
		if c.node != c.local.metadata() {
			return fmt.Errorf("local archive source configuration changed")
		}
		return c.local.bind(vm)
	}
	return backupSourceBinding(c.node, vm)
}
