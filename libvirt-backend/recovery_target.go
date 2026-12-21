package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type coldRecoveryTarget struct {
	*coldRecoveryInputs
	stagingRoot string
}

func NewColdRecoveryTarget(source executor.ColdMigrateDestination, workDirectory, stagingRoot string, worker ColdMigrationWorkerConfig) (executor.ColdRecoveryTargetProvider, error) {
	input, err := NewColdRecoveryInputs(source, workDirectory, worker)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(stagingRoot) || filepath.Clean(stagingRoot) != stagingRoot || stagingRoot == "/" {
		return nil, fmt.Errorf("invalid recovery staging root")
	}
	return &coldRecoveryTarget{input.(*coldRecoveryInputs), stagingRoot}, nil
}
func recoveryInputsEqual(a, b store.RestoreRecoveryInputs) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(aa) == string(bb)
}
func (p *coldRecoveryTarget) open(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, inputs store.RestoreRecoveryInputs, g func() error) (*restoreArtifactLease, error) {
	if err := inputs.Validate(plan, b); err != nil {
		return nil, err
	}
	if b.CurrentOwner.SourceVM.LibvirtName != b.CapturedSource.SourceVM.LibvirtName {
		return nil, fmt.Errorf("recovery target rename unsupported")
	}
	for _, root := range []string{plan.Destination.ArchiveDirectory, plan.Destination.Root, p.workDirectory} {
		if pathsOverlap(p.stagingRoot, root) {
			return nil, fmt.Errorf("recovery staging overlaps protected directories")
		}
	}
	observed, err := p.VerifyRecoveryInputs(ctx, plan, b, g)
	if err != nil {
		return nil, err
	}
	if !recoveryInputsEqual(observed, inputs) {
		return nil, fmt.Errorf("recovery inputs changed since their journal proof")
	}
	c := &backupArchiveCollector{node: p.node, target: b.Archive.Target, source: p.source, probe: p.probe}
	provider := &restoreArtifactProvider{archive: c, archiveDirectory: plan.Destination.ArchiveDirectory, recoveryDestination: &plan.Destination, workDirectory: p.workDirectory, stagingRoot: p.stagingRoot, timeout: p.timeout, compare: p.compare}
	l := &restoreArtifactLease{provider: provider, binding: b, currentMetadata: inputs.Artifacts.CurrentMetadataSHA256}
	if err = l.openFiles(); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
func (p *coldRecoveryTarget) PrepareRecoveryTarget(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, inputs store.RestoreRecoveryInputs, g func() error) (store.RestoreTargetReceipt, error) {
	var out store.RestoreTargetReceipt
	l, err := p.open(ctx, plan, b, inputs, g)
	if err != nil {
		return out, err
	}
	defer l.Close()
	out, err = l.stageTargetFiles(ctx, plan.OperationID, inputs.Artifacts, g)
	if err != nil {
		return out, err
	}
	if err = out.ValidateRecovery(plan.OperationID, plan, b, inputs.Artifacts); err != nil {
		return out, err
	}
	current, err := p.VerifyRecoveryInputs(ctx, plan, b, g)
	if err != nil {
		return out, err
	}
	if !recoveryInputsEqual(current, inputs) {
		return out, fmt.Errorf("recovery source/work changed during staging")
	}
	return out, archiveGuard(ctx, g)
}
func (p *coldRecoveryTarget) VerifyRecoveryTarget(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, inputs store.RestoreRecoveryInputs, r store.RestoreTargetReceipt, g func() error) error {
	if err := r.ValidateRecovery(plan.OperationID, plan, b, inputs.Artifacts); err != nil {
		return err
	}
	if filepath.Dir(r.Directory) != p.stagingRoot {
		return fmt.Errorf("recovery target staging configuration changed")
	}
	l, err := p.open(ctx, plan, b, inputs, g)
	if err != nil {
		return err
	}
	defer l.Close()
	if err = l.verifyTargetFiles(ctx, inputs.Artifacts, r, g); err != nil {
		return err
	}
	current, err := p.VerifyRecoveryInputs(ctx, plan, b, g)
	if err != nil {
		return err
	}
	if !recoveryInputsEqual(current, inputs) {
		return fmt.Errorf("recovery source/work changed during target verification")
	}
	return archiveGuard(ctx, g)
}
