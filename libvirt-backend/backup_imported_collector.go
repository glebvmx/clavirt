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
	"golang.org/x/sys/unix"
)

type workerImportedArchiveSource struct {
	worker ColdMigrationWorkerConfig
	source ImportedBackupSource
}

func (s workerImportedArchiveSource) observe(ctx context.Context, vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	return s.worker.ObserveImportedBackupSource(ctx, s.source, vm)
}
func (s workerImportedArchiveSource) download(ctx context.Context, vm domain.VmRecord, o executor.BackupSourceObservation, path string, w io.Writer) (BackupSourceReadReceipt, error) {
	return s.worker.DownloadImportedBackupSource(ctx, s.source, vm, o, path, w)
}

// Local cold archive only. Independent publication and restore are separate
// journalled phases; this constructor never creates or edits roots/resources.
func NewImportedColdBackupCollector(s ImportedBackupSource, observed executor.ColdMigrateNodeIdentity, root string, worker ColdMigrationWorkerConfig) (executor.ColdBackupCollector, error) {
	if s.Validate() != nil || observed != s.ColdMigrateNodeIdentity {
		return nil, fmt.Errorf("imported archive/source host scope differs")
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	if root == s.Root || strings.HasPrefix(root, s.Root+"/") || strings.HasPrefix(s.Root, root+"/") {
		return nil, fmt.Errorf("imported archive and DATA roots overlap")
	}
	fd, err := openImportedRoot(s)
	if err != nil {
		return nil, err
	}
	unix.Close(fd)
	target := store.BackupTarget{Schema: 1, NodeID: observed.ID, HostUUID: observed.HostUUID, Root: root}
	c := &backupArchiveCollector{node: s.metadata(), imported: &s, target: target, source: workerImportedArchiveSource{worker, s}, probe: importvm.ProbeImage}
	if _, err := c.Target(context.Background()); err != nil {
		return nil, err
	}
	return c, nil
}
