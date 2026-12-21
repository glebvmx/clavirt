package libvirtbackend

import (
	"context"
	"fmt"
	"io"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

// Same-owner restore only. The captured receipt is never repinned to the copy's
// path or host. An explicit copiedArchive selects local received bytes; every
// archive/work byte and original receipt is still verified under the VM fence.
// This does not grant cross-host promotion, source-loss recovery or power.
func NewLocalColdRestoreRuntimeArtifacts(source LocalBackupSource, observed executor.ColdMigrateNodeIdentity, archive, copiedArchive, work, staging string, worker ColdMigrationWorkerConfig) (executor.ColdRestoreArtifactProvider, error) {
	if err := source.Validate(); err != nil {
		return nil, err
	}
	if observed != source.ColdMigrateNodeIdentity {
		return nil, fmt.Errorf("local restore source differs from observed host")
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	roots := []string{archive, work, staging, source.Root}
	if copiedArchive != "" {
		roots = append(roots, copiedArchive)
	}
	for j, p := range roots {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return nil, fmt.Errorf("local restore paths must be canonical")
		}
		for _, q := range roots[:j] {
			if pathsOverlap(p, q) {
				return nil, fmt.Errorf("local restore directories overlap")
			}
		}
	}
	target := store.BackupTarget{Schema: 1, NodeID: source.ID, HostUUID: source.HostUUID, Root: archive}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	return &lazyRestoreArtifacts{source: source.metadata(), local: &source, open: func() (executor.ColdRestoreArtifactProvider, error) {
		// Preparation files are deliberately opened lazily; their loss must not
		// disable the independent resolver after an uncertain define outcome.
		for _, dir := range []string{work, staging} {
			f, err := archiveOpenRoot(dir)
			if err != nil {
				return nil, err
			}
			f.Close()
		}
		c := &backupArchiveCollector{node: source.metadata(), local: &source, target: target, source: workerLocalArchiveSource{worker, source}, probe: importvm.ProbeImage}
		p := &restoreArtifactProvider{archive: c, archiveDirectory: copiedArchive, workDirectory: work, stagingRoot: staging, timeout: worker.TransferTimeout, compare: compareRestoreImages, definitionWorker: &worker}
		p.transferFactory = func(b store.RestoreBinding, r store.RestoreTargetReceipt) (restoreTransferNode, error) {
			if err := source.bind(b.CurrentOwner.SourceVM); err != nil {
				return nil, err
			}
			return &localRestoreTransfer{worker: coldWorkerNode{config: worker}, source: source, binding: b, target: r}, nil
		}
		return p, nil
	}}, nil
}

func NewLocalColdRestoreResolutionProvider(source LocalBackupSource, observed executor.ColdMigrateNodeIdentity, worker ColdMigrationWorkerConfig) (executor.ColdRestoreResolutionProvider, error) {
	if err := source.Validate(); err != nil {
		return nil, err
	}
	if observed != source.ColdMigrateNodeIdentity {
		return nil, fmt.Errorf("local restore resolver differs from observed host")
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	return &restoreResolutionProvider{worker: worker, source: source.metadata(), local: &source}, nil
}

type localRestoreTransfer struct {
	worker  coldWorkerNode
	source  LocalBackupSource
	binding store.RestoreBinding
	target  store.RestoreTargetReceipt
}

func (n *localRestoreTransfer) call(ctx context.Context, req coldWorkerRequest, data io.Reader) error {
	req.LocalRestore, req.VM, req.RestoreTarget = &n.source, n.binding.CurrentOwner.SourceVM, &n.target
	_, err := n.worker.call(ctx, req, data, true)
	return err
}
func (n *localRestoreTransfer) Ready(ctx context.Context, facts []executor.ColdMigrateNetworkFact, xml string, needed int64) error {
	if xml != n.target.DomainXML || needed < 0 {
		return fmt.Errorf("local restore readiness repinned")
	}
	return n.call(ctx, coldWorkerRequest{Method: "restore-local-ready", Networks: facts, File: executor.ColdMigrateTransferredFile{Size: needed}}, nil)
}
func (n *localRestoreTransfer) Upload(ctx context.Context, vm, ns string, f executor.ColdMigrateTransferredFile, data io.Reader) error {
	if vm != n.binding.CurrentOwner.SourceVM.VmID || ns != n.target.Namespace {
		return fmt.Errorf("local restore upload repinned")
	}
	return n.call(ctx, coldWorkerRequest{Method: "restore-local-upload", File: f}, data)
}
func (n *localRestoreTransfer) Verify(ctx context.Context, name string, size int64, sha string) error {
	for _, f := range n.target.Files {
		if f.Name == name && f.Bytes == size && f.SHA256 == sha {
			return n.call(ctx, coldWorkerRequest{Method: "restore-local-verify", File: executor.ColdMigrateTransferredFile{Rel: f.WorkPath, Size: size, SHA256: sha}}, nil)
		}
	}
	return fmt.Errorf("local restore verify outside sealed target")
}
func (*localRestoreTransfer) Close() error { return nil }
