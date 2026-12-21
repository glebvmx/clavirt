package libvirtbackend

import (
	"context"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	"path/filepath"
)

// Runtime configuration is validated without opening archive/work directories.
// Loss of local preparation files must not prevent starting the independent
// resolver to verify a terminal state or restore the saved inactive definition.
func NewColdRestoreRuntimeArtifacts(source executor.ColdMigrateDestination, host executor.ColdMigrateNodeIdentity, archive, work, staging string, worker ColdMigrationWorkerConfig) (executor.ColdRestoreArtifactProvider, error) {
	if err := source.CheckPKI(); err != nil {
		return nil, err
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	if host.ID == "" || host.HostUUID == "" {
		return nil, fmt.Errorf("restore archive host missing")
	}
	roots := []string{archive, work, staging}
	for j, p := range roots {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return nil, fmt.Errorf("restore roots must be canonical absolute directories")
		}
		for _, q := range roots[:j] {
			if pathsOverlap(p, q) {
				return nil, fmt.Errorf("restore roots overlap")
			}
		}
	}
	return &lazyRestoreArtifacts{source: source, open: func() (executor.ColdRestoreArtifactProvider, error) {
		return NewColdRestoreDefinitionArtifacts(source, host, archive, work, staging, worker)
	}}, nil
}

type lazyRestoreArtifacts struct {
	source executor.ColdMigrateDestination
	local  *LocalBackupSource
	open   func() (executor.ColdRestoreArtifactProvider, error)
}

func (p *lazyRestoreArtifacts) SourceIdentity(ctx context.Context, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
	if err := ctx.Err(); err != nil {
		return executor.ColdMigrateNodeIdentity{}, err
	}
	var err error
	if p.local != nil {
		err = p.local.bind(vm)
	} else {
		err = backupSourceBinding(p.source, vm)
	}
	if err != nil {
		return executor.ColdMigrateNodeIdentity{}, err
	}
	return p.source.ColdMigrateNodeIdentity, nil
}
func (p *lazyRestoreArtifacts) Open(ctx context.Context, b store.RestoreBinding, g func() error) (executor.ColdRestoreArtifactLease, error) {
	if err := archiveGuard(ctx, g); err != nil {
		return nil, err
	}
	provider, err := p.open()
	if err != nil {
		return nil, err
	}
	return provider.Open(ctx, b, g)
}
func (p *lazyRestoreArtifacts) RestoreDefinitionEnabled() bool { return true }
func (p *lazyRestoreArtifacts) OpenDefinition(ctx context.Context, b store.RestoreBinding, a store.RestoreArtifactReceipt, t store.RestoreTargetReceipt, g func() error) (executor.ColdRestoreDefinitionLease, error) {
	if err := archiveGuard(ctx, g); err != nil {
		return nil, err
	}
	provider, err := p.open()
	if err != nil {
		return nil, err
	}
	return provider.(executor.ColdRestoreDefinitionProvider).OpenDefinition(ctx, b, a, t, g)
}
