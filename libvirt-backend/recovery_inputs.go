package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

type coldRecoveryInputs struct {
	handoff       *RecoveryHandoffPin
	node          executor.ColdMigrateDestination
	source        backupArchiveSource
	workDirectory string
	timeout       time.Duration
	localHost     func() (string, error)
	probe         func(context.Context, string, string) (importvm.ImageInfo, error)
	compare       func(context.Context, []*os.File, string, string, string) error
}

// Explicit configuration, no daemon default. First profile keeps historical and
// current source on the same TLS peer, but executes against an independent local
// target/archive copy. No source path or historical receipt is repinned.
func NewColdRecoveryInputs(source executor.ColdMigrateDestination, workDirectory string, worker ColdMigrationWorkerConfig) (executor.ColdRecoveryInputProvider, error) {
	if err := source.Validate(); err != nil {
		return nil, err
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(workDirectory) || filepath.Clean(workDirectory) != workDirectory || workDirectory == "/" {
		return nil, fmt.Errorf("invalid recovery work directory")
	}
	return &coldRecoveryInputs{node: source, source: workerArchiveSource{worker, source}, workDirectory: workDirectory, timeout: worker.TransferTimeout, localHost: localRecoveryHost, probe: importvm.ProbeImage, compare: compareRestoreImages}, nil
}
func localRecoveryHost() (string, error) {
	b, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return "", err
	}
	defer b.Close()
	return b.HostUUID()
}
func (p *coldRecoveryInputs) VerifyRecoveryInputs(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, g func() error) (store.RestoreRecoveryInputs, error) {
	var out store.RestoreRecoveryInputs
	if err := plan.Validate(plan.OperationID, b); err != nil {
		return out, err
	}
	if err := archiveGuard(ctx, g); err != nil {
		return out, err
	}
	if p.localHost == nil || (p.source == nil && p.handoff == nil) || p.probe == nil || p.compare == nil || p.timeout <= 0 {
		return out, fmt.Errorf("recovery native readers unavailable")
	}
	host, err := p.localHost()
	if err != nil || host != plan.Destination.HostUUID {
		return out, fmt.Errorf("recovery target filesystem is not local")
	}
	for _, source := range []store.BackupBinding{b.CapturedSource, b.CurrentOwner} {
		if source.HostUUID != p.node.HostUUID || backupSourceIdentity(p.node.ColdMigrateNodeIdentity, source.SourceVM) != nil || (p.handoff == nil && backupSourceBinding(p.node, source.SourceVM) != nil) {
			return out, fmt.Errorf("recovery source config differs from bound source")
		}
	}
	if restoreLocalPathsOverlap(p.workDirectory, plan.Destination.ArchiveDirectory) || restoreLocalPathsOverlap(p.workDirectory, plan.Destination.Root) {
		return out, fmt.Errorf("recovery work/archive/target paths overlap")
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	if p.handoff != nil {
		return p.verifySealedInputs(ctx, plan, b, g)
	}
	c := &backupArchiveCollector{node: p.node, target: b.Archive.Target, source: p.source, probe: p.probe}
	provider := &restoreArtifactProvider{archive: c, archiveDirectory: plan.Destination.ArchiveDirectory, workDirectory: p.workDirectory, timeout: p.timeout, compare: p.compare}
	lease, err := provider.Open(ctx, b, g)
	if err != nil {
		return out, err
	}
	defer lease.Close()
	artifacts, err := lease.Verify(ctx, g)
	if err != nil {
		return out, err
	}
	observed, err := c.observe(ctx, b.CurrentOwner)
	if err != nil {
		return out, err
	}
	if observed.MetadataSHA256 != artifacts.CurrentMetadataSHA256 {
		return out, fmt.Errorf("recovery source changed after file verification")
	}
	actual, err := p.localHost()
	if err != nil || actual != host {
		return out, fmt.Errorf("recovery local host changed")
	}
	native, _ := json.Marshal(observed)
	out = store.RestoreRecoveryInputs{Schema: 1, PlanSHA256: store.RestoreRecoveryPlanSHA256(plan), LocalHostUUID: host, Artifacts: artifacts, SourceNativeJSON: native}
	if err = out.Validate(plan, b); err != nil {
		return store.RestoreRecoveryInputs{}, err
	}
	return out, archiveGuard(ctx, g)
}
func restoreLocalPathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
