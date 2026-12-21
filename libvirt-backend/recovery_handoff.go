package libvirtbackend

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

type recoverySourceSealer struct {
	source    LocalBackupSource
	reader    backupArchiveSource
	localHost func() (string, error)
}

func NewRecoverySourceSealer(source LocalBackupSource, worker ColdMigrationWorkerConfig) (executor.ColdRecoverySourceSealer, executor.ColdRestoreArtifactProvider, error) {
	if err := source.Validate(); err != nil {
		return nil, nil, err
	}
	if err := worker.Validate(); err != nil {
		return nil, nil, err
	}
	p := &recoverySourceSealer{source, workerLocalArchiveSource{worker, source}, localRecoveryHost}
	return p, p, nil
}
func (p *recoverySourceSealer) SourceIdentity(ctx context.Context, v domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
	if err := ctx.Err(); err != nil {
		return executor.ColdMigrateNodeIdentity{}, err
	}
	if err := p.source.bind(v); err != nil {
		return executor.ColdMigrateNodeIdentity{}, err
	}
	host, err := p.localHost()
	if err != nil || host != p.source.HostUUID {
		return executor.ColdMigrateNodeIdentity{}, fmt.Errorf("handoff source is not local")
	}
	return p.source.ColdMigrateNodeIdentity, nil
}
func (p *recoverySourceSealer) Open(context.Context, store.RestoreBinding, func() error) (executor.ColdRestoreArtifactLease, error) {
	return nil, fmt.Errorf("source handoff grants no restore IO")
}
func (p *recoverySourceSealer) ObserveRecoverySource(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, g func() error) (string, string, json.RawMessage, error) {
	if err := plan.Validate(plan.OperationID, b); err != nil {
		return "", "", nil, err
	}
	if err := archiveGuard(ctx, g); err != nil {
		return "", "", nil, err
	}
	if _, err := p.SourceIdentity(ctx, b.CurrentOwner.SourceVM); err != nil {
		return "", "", nil, err
	}
	c := backupArchiveCollector{node: p.source.metadata(), local: &p.source, source: p.reader}
	before, err := c.observe(ctx, b.CurrentOwner)
	if err != nil {
		return "", "", nil, err
	}
	if err = archiveGuard(ctx, g); err != nil {
		return "", "", nil, err
	}
	after, err := c.observe(ctx, b.CurrentOwner)
	if err != nil {
		return "", "", nil, err
	}
	if before.MetadataSHA256 != after.MetadataSHA256 {
		return "", "", nil, fmt.Errorf("handoff source changed during sealing")
	}
	if _, err = p.SourceIdentity(ctx, b.CurrentOwner.SourceVM); err != nil {
		return "", "", nil, err
	}
	if err = archiveGuard(ctx, g); err != nil {
		return "", "", nil, err
	}
	raw, err := json.Marshal(after)
	return p.source.HostUUID, after.MetadataSHA256, raw, err
}

// Config pins the one original operation and immutable source-journal audit.
// It is not an observation reader; cached native JSON never enters observe().
type RecoveryHandoffPin struct {
	OperationID string
	SHA256      string
	Read        func(string) (store.RecoverySourceHandoff, error)
}

func (p RecoveryHandoffPin) read(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, g func() error) (store.RecoverySourceHandoff, error) {
	var h store.RecoverySourceHandoff
	if err := archiveGuard(ctx, g); err != nil {
		return h, err
	}
	if p.Read == nil || len(p.SHA256) != 64 || p.OperationID != plan.OperationID {
		return h, fmt.Errorf("handoff operation/configuration absent or changed")
	}
	h, err := p.Read(plan.OperationID)
	if err != nil {
		return h, err
	}
	if err = h.Validate(plan, b); err != nil {
		return h, err
	}
	if store.RecoveryProofSHA256(h) != p.SHA256 {
		return h, fmt.Errorf("handoff journal digest differs from trusted pin")
	}
	return h, archiveGuard(ctx, g)
}

// Whole native target path, with no source endpoint or source reader. Every
// phase revalidates the pinned journal/fence and local bytes. Default stays nil.
func NewSealedColdRecoveryRuntime(source LocalBackupSource, pin RecoveryHandoffPin, work, stage string, worker ColdMigrationWorkerConfig) (executor.ColdRecoveryInputProvider, executor.ColdRecoveryTargetProvider, executor.ColdRecoveryTransferProvider, executor.ColdRecoveryDefinitionProvider, executor.ColdRecoveryResolutionProvider, error) {
	fail := func(err error) (executor.ColdRecoveryInputProvider, executor.ColdRecoveryTargetProvider, executor.ColdRecoveryTransferProvider, executor.ColdRecoveryDefinitionProvider, executor.ColdRecoveryResolutionProvider, error) {
		return nil, nil, nil, nil, nil, err
	}
	if err := source.Validate(); err != nil {
		return fail(err)
	}
	if err := worker.Validate(); err != nil {
		return fail(err)
	}
	hash, hashErr := hex.DecodeString(pin.SHA256)
	if pin.Read == nil || pin.OperationID == "" || hashErr != nil || len(hash) != 32 || hex.EncodeToString(hash) != pin.SHA256 {
		return fail(fmt.Errorf("sealed recovery requires exact operation/audit pin"))
	}
	for _, p := range []string{work, stage} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fail(fmt.Errorf("invalid sealed recovery paths"))
		}
	}
	if pathsOverlap(work, stage) {
		return fail(fmt.Errorf("sealed recovery paths overlap"))
	}
	input := &coldRecoveryInputs{node: source.metadata(), workDirectory: work, timeout: worker.TransferTimeout, localHost: localRecoveryHost, probe: importvm.ProbeImage, compare: compareRestoreImages, handoff: &pin}
	target := &coldRecoveryTarget{input, stage}
	transfer := &coldRecoveryTransfer{target, worker}
	definition := &coldRecoveryDefinition{transfer}
	resolver := &coldRecoveryResolver{source: source.metadata(), worker: worker, handoff: &pin}
	return input, target, transfer, definition, resolver, nil
}

func (p *coldRecoveryInputs) verifySealedInputs(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, g func() error) (store.RestoreRecoveryInputs, error) {
	var out store.RestoreRecoveryInputs
	h, err := p.handoff.read(ctx, plan, b, g)
	if err != nil {
		return out, err
	}
	c := &backupArchiveCollector{node: p.node, target: b.Archive.Target, probe: p.probe}
	provider := &restoreArtifactProvider{archive: c, archiveDirectory: plan.Destination.ArchiveDirectory, workDirectory: p.workDirectory, timeout: p.timeout, compare: p.compare}
	lease := &restoreArtifactLease{provider: provider, binding: b, currentMetadata: h.MetadataSHA256}
	defer lease.Close()
	if err = lease.openFiles(); err != nil {
		return out, err
	}
	artifacts, err := lease.verifyFiles(ctx, g)
	if err != nil {
		return out, err
	}
	artifacts.CurrentMetadataSHA256 = h.MetadataSHA256
	out = store.RestoreRecoveryInputs{Schema: 2, HandoffSHA256: p.handoff.SHA256, PlanSHA256: store.RestoreRecoveryPlanSHA256(plan), LocalHostUUID: plan.Destination.HostUUID, Artifacts: artifacts, SourceNativeJSON: h.SourceNativeJSON}
	if err = out.Validate(plan, b); err != nil {
		return store.RestoreRecoveryInputs{}, err
	}
	if _, err = p.handoff.read(ctx, plan, b, g); err != nil {
		return store.RestoreRecoveryInputs{}, err
	}
	host, err := p.localHost()
	if err != nil || host != plan.Destination.HostUUID {
		return store.RestoreRecoveryInputs{}, fmt.Errorf("sealed recovery target host changed")
	}
	return out, archiveGuard(ctx, g)
}
