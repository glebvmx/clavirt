package libvirtbackend

import (
	"context"
	"fmt"
	"io"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

// Private composition over the existing deadline/reaped native worker. No
// define, power, remove, overwrite or source-write capability is exposed here.
type restoreTransferNode interface {
	Ready(context.Context, []executor.ColdMigrateNetworkFact, string, int64) error
	Upload(context.Context, string, string, executor.ColdMigrateTransferredFile, io.Reader) error
	Verify(context.Context, string, int64, string) error
	Close() error
}
type restoreWorkerTransfer struct{ node coldWorkerNode }

func (w *restoreWorkerTransfer) Ready(ctx context.Context, networks []executor.ColdMigrateNetworkFact, xml string, needed int64) error {
	r, err := w.node.call(ctx, coldWorkerRequest{Method: "probe"}, nil, false)
	if err != nil {
		return err
	}
	if r.Identity != w.node.dest.ColdMigrateNodeIdentity {
		return fmt.Errorf("restore transfer physical identity differs")
	}
	for _, req := range []coldWorkerRequest{{Method: "network-check", Networks: networks}, {Method: "runtime-check", XML: xml}, {Method: "capacity-check", File: executor.ColdMigrateTransferredFile{Size: needed}}} {
		if _, err = w.node.call(ctx, req, nil, false); err != nil {
			return err
		}
	}
	return nil
}
func (w *restoreWorkerTransfer) Upload(ctx context.Context, vm, ns string, f executor.ColdMigrateTransferredFile, r io.Reader) error {
	return w.node.UploadFresh(ctx, vm, ns, f, r)
}
func (w *restoreWorkerTransfer) Verify(ctx context.Context, name string, bytes int64, hash string) error {
	_, err := w.node.call(ctx, coldWorkerRequest{Method: "verify", Name: name, File: executor.ColdMigrateTransferredFile{Size: bytes, SHA256: hash}}, nil, true)
	return err
}
func (w *restoreWorkerTransfer) Close() error { return nil }

func NewColdRestoreTransferArtifacts(source executor.ColdMigrateDestination, host executor.ColdMigrateNodeIdentity, archiveRoot, workDirectory, stagingRoot string, worker ColdMigrationWorkerConfig) (executor.ColdRestoreArtifactProvider, error) {
	provider, err := NewColdRestoreTargetArtifacts(source, host, archiveRoot, workDirectory, stagingRoot, worker)
	if err != nil {
		return nil, err
	}
	p := provider.(*restoreArtifactProvider)
	p.transferFactory = func(store.RestoreBinding, store.RestoreTargetReceipt) (restoreTransferNode, error) {
		return &restoreWorkerTransfer{coldWorkerNode{config: worker, dest: source}}, nil
	}
	return p, nil
}
func (l *restoreArtifactLease) transferOwner(ctx context.Context, r store.RestoreTargetReceipt, g func() error) error {
	if l.closed || l.provider.transferFactory == nil {
		return fmt.Errorf("restore transfer explicitly disabled")
	}
	if err := archiveGuard(ctx, g); err != nil {
		return err
	}
	node := l.provider.archive.node
	if r.NodeID != node.ID || r.HostUUID != node.HostUUID || r.Pool != node.StoragePool || r.Root != node.StorageRoot || filepath.Dir(r.Directory) != l.provider.stagingRoot {
		return fmt.Errorf("restore transfer configuration changed")
	}
	current, err := l.provider.archive.observe(ctx, l.binding.CurrentOwner)
	if err != nil {
		return err
	}
	if current.MetadataSHA256 != l.currentMetadata {
		return fmt.Errorf("restore current cold metadata changed")
	}
	for _, f := range r.Files {
		for _, old := range current.Files {
			if filepath.Join(r.Root, f.Name) == old.SourcePath {
				return fmt.Errorf("restore target aliases current data")
			}
		}
	}
	return archiveGuard(ctx, g)
}
func (l *restoreArtifactLease) CheckTarget(ctx context.Context, a store.RestoreArtifactReceipt, r store.RestoreTargetReceipt, needed int64, g func() error) error {
	if err := r.Validate(r.OperationID, l.binding, a); err != nil {
		return err
	}
	if needed < 0 {
		return fmt.Errorf("negative restore budget")
	}
	if err := l.transferOwner(ctx, r, g); err != nil {
		return err
	}
	var captured archiveProof
	if err := archiveReadJSON(l.archive, "OWNERPROOF.json", &captured); err != nil {
		return err
	}
	facts, err := executor.CollectColdMigrateNetworks(r.DomainXML, func(kind, name string) (string, error) {
		if kind == "network" {
			for _, n := range captured.Source.Networks {
				if n.Name == name {
					return n.XML, nil
				}
			}
		}
		return "", fmt.Errorf("archived network metadata unavailable")
	})
	if err != nil {
		return err
	}
	node, err := l.provider.transferFactory(l.binding, r)
	if err != nil {
		return err
	}
	if node == nil {
		return fmt.Errorf("restore transfer node missing")
	}
	defer node.Close()
	if err = node.Ready(ctx, facts, r.DomainXML, needed); err != nil {
		return err
	}
	return l.transferOwner(ctx, r, g)
}
func (l *restoreArtifactLease) transferFile(r store.RestoreTargetReceipt, f store.RestoreTargetFile) error {
	for _, sealed := range r.Files {
		if sealed == f {
			name, err := store.MigrationDestinationObject(l.binding.CurrentOwner.SourceVM.VmID, r.Namespace, f.WorkPath)
			if err != nil || name != f.Name {
				return fmt.Errorf("restore upload name differs")
			}
			return nil
		}
	}
	return fmt.Errorf("restore file outside sealed target")
}
func (l *restoreArtifactLease) UploadTargetFile(ctx context.Context, r store.RestoreTargetReceipt, f store.RestoreTargetFile, g func() error) error {
	if err := l.transferFile(r, f); err != nil {
		return err
	}
	if err := l.transferOwner(ctx, r, g); err != nil {
		return err
	}
	dir, err := archiveOpenRoot(r.Directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	source, err := archiveChild(dir, f.Name, false)
	if err != nil {
		return err
	}
	defer source.Close()
	if err = verifyRestoreFile(ctx, dir, f.Name, source, f.Bytes, f.SHA256); err != nil {
		return err
	}
	if _, err = source.Seek(0, 0); err != nil {
		return err
	}
	node, err := l.provider.transferFactory(l.binding, r)
	if err != nil {
		return err
	}
	if node == nil {
		return fmt.Errorf("restore transfer node missing")
	}
	defer node.Close()
	if err = node.Upload(ctx, l.binding.CurrentOwner.SourceVM.VmID, r.Namespace, executor.ColdMigrateTransferredFile{Rel: f.WorkPath, Size: f.Bytes, SHA256: f.SHA256}, &archiveContextReader{ctx, source}); err != nil {
		return err
	}
	if err = verifyRestoreFile(ctx, dir, f.Name, source, f.Bytes, f.SHA256); err != nil {
		return err
	}
	if err = archiveSamePath(dir); err != nil {
		return err
	}
	return l.transferOwner(ctx, r, g)
}
func (l *restoreArtifactLease) VerifyTargetFile(ctx context.Context, r store.RestoreTargetReceipt, f store.RestoreTargetFile, g func() error) error {
	if err := l.transferFile(r, f); err != nil {
		return err
	}
	if err := l.transferOwner(ctx, r, g); err != nil {
		return err
	}
	node, err := l.provider.transferFactory(l.binding, r)
	if err != nil {
		return err
	}
	if node == nil {
		return fmt.Errorf("restore transfer node missing")
	}
	defer node.Close()
	if err = node.Verify(ctx, f.Name, f.Bytes, f.SHA256); err != nil {
		return err
	}
	return archiveGuard(ctx, g)
}
