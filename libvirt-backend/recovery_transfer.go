package libvirtbackend

import (
	"context"
	"fmt"
	"io"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	"golang.org/x/sys/unix"
)

type coldRecoveryTransfer struct {
	*coldRecoveryTarget
	worker ColdMigrationWorkerConfig
}

func NewColdRecoveryTransfer(source executor.ColdMigrateDestination, work, stage string, worker ColdMigrationWorkerConfig) (executor.ColdRecoveryTransferProvider, error) {
	p, err := NewColdRecoveryTarget(source, work, stage, worker)
	if err != nil {
		return nil, err
	}
	return &coldRecoveryTransfer{p.(*coldRecoveryTarget), worker}, nil
}

type recoveryTransferLease struct {
	provider *coldRecoveryTransfer
	files    *restoreArtifactLease
	scope    recoveryNativeRequest
	networks []executor.ColdMigrateNetworkFact
}

func (p *coldRecoveryTransfer) OpenRecoveryTransfer(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, input store.RestoreRecoveryInputs, target store.RestoreTargetReceipt, g func() error) (executor.ColdRecoveryTransferLease, error) {
	if err := p.VerifyRecoveryTarget(ctx, plan, b, input, target, g); err != nil {
		return nil, err
	}
	files, err := p.open(ctx, plan, b, input, g)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			files.Close()
		}
	}()
	if err = files.verifyTargetFiles(ctx, input.Artifacts, target, g); err != nil {
		return nil, err
	}
	var captured archiveProof
	if err = archiveReadJSON(files.archive, "OWNERPROOF.json", &captured); err != nil {
		return nil, err
	}
	networks, err := executor.CollectColdMigrateNetworks(target.DomainXML, func(kind, name string) (string, error) {
		for _, n := range captured.Source.Networks {
			if kind == "network" && n.Name == name {
				return n.XML, nil
			}
		}
		return "", fmt.Errorf("captured recovery network missing")
	})
	if err != nil {
		return nil, err
	}
	ok = true
	return &recoveryTransferLease{p, files, recoveryNativeRequest{plan, b, input, target}, networks}, nil
}
func (l *recoveryTransferLease) Close() error { return l.files.Close() }
func (l *recoveryTransferLease) guard(ctx context.Context, g func() error) error {
	if l.files.closed {
		return fmt.Errorf("recovery transfer lease closed")
	}
	if err := archiveGuard(ctx, g); err != nil {
		return err
	}
	fresh, err := l.provider.VerifyRecoveryInputs(ctx, l.scope.Plan, l.scope.Binding, g)
	if err != nil {
		return err
	}
	if !recoveryInputsEqual(fresh, l.scope.Inputs) {
		return fmt.Errorf("recovery transfer source/work changed")
	}
	return archiveGuard(ctx, g)
}
func (l *recoveryTransferLease) call(ctx context.Context, method string, f executor.ColdMigrateTransferredFile, name string, r io.Reader) error {
	n := coldWorkerNode{config: l.provider.worker}
	_, err := n.call(ctx, coldWorkerRequest{Method: method, Recovery: &l.scope, File: f, Name: name, Networks: l.networks}, r, true)
	return err
}
func (l *recoveryTransferLease) CheckTarget(ctx context.Context, needed int64, g func() error) error {
	if err := l.guard(ctx, g); err != nil {
		return err
	}
	if err := l.call(ctx, "recovery-local-ready", executor.ColdMigrateTransferredFile{Size: needed}, "", nil); err != nil {
		return err
	}
	return l.guard(ctx, g)
}
func (l *recoveryTransferLease) file(f store.RestoreTargetFile) error {
	for _, owned := range l.scope.Target.Files {
		if owned == f {
			return nil
		}
	}
	return fmt.Errorf("recovery file outside target")
}
func (l *recoveryTransferLease) Upload(ctx context.Context, f store.RestoreTargetFile, g func() error) error {
	if err := l.file(f); err != nil {
		return err
	}
	if err := l.guard(ctx, g); err != nil {
		return err
	}
	dir, err := archiveOpenRoot(l.scope.Target.Directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = unix.Flock(int(dir.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return err
	}
	file, err := archiveChild(dir, f.Name, false)
	if err != nil {
		return err
	}
	defer file.Close()
	if err = verifyRestoreFile(ctx, dir, f.Name, file, f.Bytes, f.SHA256); err != nil {
		return err
	}
	if _, err = file.Seek(0, 0); err != nil {
		return err
	}
	if err = l.call(ctx, "recovery-local-upload", executor.ColdMigrateTransferredFile{Rel: f.WorkPath, Size: f.Bytes, SHA256: f.SHA256}, f.Name, file); err != nil {
		return err
	}
	if err = verifyRestoreFile(ctx, dir, f.Name, file, f.Bytes, f.SHA256); err != nil {
		return err
	}
	return l.guard(ctx, g)
}
func (l *recoveryTransferLease) Verify(ctx context.Context, f store.RestoreTargetFile, g func() error) error {
	if err := l.file(f); err != nil {
		return err
	}
	if filepath.Base(f.Name) != f.Name {
		return fmt.Errorf("invalid recovery volume name")
	}
	if err := l.guard(ctx, g); err != nil {
		return err
	}
	if err := l.call(ctx, "recovery-local-verify", executor.ColdMigrateTransferredFile{Rel: f.WorkPath, Size: f.Bytes, SHA256: f.SHA256}, f.Name, nil); err != nil {
		return err
	}
	return l.guard(ctx, g)
}
