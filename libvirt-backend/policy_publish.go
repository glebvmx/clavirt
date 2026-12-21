package libvirtbackend

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

// Trusted server paths, never supplied by staff requests. Constructor is pure;
// Publish performs actual bounded checkpoint/transport IO under the caller guard.
type BackupPolicyPublishConfig struct {
	Python         string `json:"python"`
	Script         string `json:"script"`
	Journal        string `json:"journal"`
	CheckpointRoot string `json:"checkpoint_root"`
	ArchiveRoot    string `json:"archive_root"`
}

func (c BackupPolicyPublishConfig) validate() error {
	for _, p := range []string{c.Python, c.Script, c.Journal, c.CheckpointRoot, c.ArchiveRoot} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fmt.Errorf("invalid private source job path")
		}
	}
	if c.CheckpointRoot == c.ArchiveRoot {
		return fmt.Errorf("source checkpoint and archive roots overlap")
	}
	return nil
}

type nativePolicyPublisher struct {
	source        LocalBackupSource
	imported      *ImportedBackupSource
	target        BackupPolicyVerificationTarget
	worker        ColdMigrationWorkerConfig
	config        BackupPolicyPublishConfig
	command       func(context.Context) *exec.Cmd // tests: source SDK worker
	pythonCommand func(context.Context) *exec.Cmd // tests: controlled process
}

// Pure immutable template; only a real admitted journal ID can instantiate it.
// No placeholder point/job, receiver mutation or shared-provider assignment.
func NewLocalBackupPolicyPublisherTemplate(s LocalBackupSource, t BackupPolicyVerificationTarget, w ColdMigrationWorkerConfig, c BackupPolicyPublishConfig) (func(string) (executor.BackupPolicyPublisher, error), error) {
	if s.Validate() != nil || t.validateJobScope(false, true) != nil || w.Validate() != nil || c.validate() != nil || s.ID != t.SourceNode || s.HostUUID != t.SourceHost || t.MaxBytes > 128<<30 {
		return nil, fmt.Errorf("invalid unbound one-slot publisher template")
	}
	return func(id string) (executor.BackupPolicyPublisher, error) {
		target := t
		target.SlotOperationID = id
		return NewLocalBackupPolicyPublisher(s, target, w, c)
	}, nil
}

func NewLocalBackupPolicyPublisher(s LocalBackupSource, t BackupPolicyVerificationTarget, w ColdMigrationWorkerConfig, c BackupPolicyPublishConfig) (executor.BackupPolicyPublisher, error) {
	if s.Validate() != nil || t.validateScope(false) != nil || w.Validate() != nil || c.validate() != nil || s.ID != t.SourceNode || s.HostUUID != t.SourceHost || t.MaxBytes > 128<<30 {
		return nil, fmt.Errorf("invalid unbound policy source job")
	}
	return &nativePolicyPublisher{source: s, target: t, worker: w, config: c}, nil
}
func NewImportedBackupPolicyPublisherTemplate(s ImportedBackupSource, t BackupPolicyVerificationTarget, w ColdMigrationWorkerConfig, c BackupPolicyPublishConfig) (func(string) (executor.BackupPolicyPublisher, error), error) {
	if s.Validate() != nil || t.validateJobScope(false, true) != nil || w.Validate() != nil || c.validate() != nil || s.ID != t.SourceNode || s.HostUUID != t.SourceHost || s.UUID != t.VMUUID || t.MaxBytes > 128<<30 {
		return nil, fmt.Errorf("invalid imported policy publisher template")
	}
	return func(id string) (executor.BackupPolicyPublisher, error) {
		target := t
		target.SlotOperationID = id
		return NewImportedBackupPolicyPublisher(s, target, w, c)
	}, nil
}
func NewImportedBackupPolicyPublisher(s ImportedBackupSource, t BackupPolicyVerificationTarget, w ColdMigrationWorkerConfig, c BackupPolicyPublishConfig) (executor.BackupPolicyPublisher, error) {
	if s.Validate() != nil || t.validateScope(false) != nil || w.Validate() != nil || c.validate() != nil || s.ID != t.SourceNode || s.HostUUID != t.SourceHost || s.UUID != t.VMUUID || t.MaxBytes > 128<<30 {
		return nil, fmt.Errorf("invalid imported policy publisher scope")
	}
	return &nativePolicyPublisher{imported: &s, target: t, worker: w, config: c}, nil
}
func (p *nativePolicyPublisher) sourceIdentity() executor.ColdMigrateNodeIdentity {
	if p.imported != nil {
		return p.imported.ColdMigrateNodeIdentity
	}
	return p.source.ColdMigrateNodeIdentity
}
func (p *nativePolicyPublisher) SourceIdentity(ctx context.Context, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
	// Only source observation: no placeholder digest is a remote point/proof.
	reader := nativePolicyOutcomeProvider{source: p.source, imported: p.imported, target: p.target, worker: p.worker, command: p.command}
	return reader.SourceIdentity(ctx, vm)
}

type policySourceDescriptor struct {
	Schema           int    `json:"schema"`
	Binding          string `json:"source_binding_sha256"`
	SnapshotSHA256   string `json:"snapshot_sha256"`
	SnapshotBytes    int64  `json:"snapshot_bytes"`
	IntentJSON       string `json:"intent_json"`
	IntentJSONSHA256 string `json:"intent_json_sha256"`
	PolicyCompleted  *bool  `json:"policy_completed"`
	ExecutionGranted *bool  `json:"execution_granted"`
}

func (d policySourceDescriptor) validate(intent store.BackupPolicyCheckpointIntent) error {
	var actual store.BackupPolicyCheckpointIntent
	if d.Schema != 1 || !policyDigest.MatchString(d.Binding) || !policyDigest.MatchString(d.SnapshotSHA256) || d.SnapshotBytes <= 0 || d.SnapshotBytes > 128<<30 || len(d.IntentJSON) > 1<<20 || archiveHash([]byte(d.IntentJSON)) != d.IntentJSONSHA256 || decodePolicyJSON([]byte(d.IntentJSON), &actual) != nil || !samePolicyJSON(actual, intent) || !policyFalse(d.PolicyCompleted) || !policyFalse(d.ExecutionGranted) {
		return fmt.Errorf("produced checkpoint differs from original full intent")
	}
	return nil
}
func (p *nativePolicyPublisher) Publish(parent context.Context, intent store.BackupPolicyCheckpointIntent, journal string, check func() error) (executor.BackupPolicyOutcomeProvider, error) {
	deadline, ok := parent.Deadline()
	if !ok || check == nil || journal != p.config.Journal || p.target.bindIntent(intent) != nil || intent.Receipt.Target.Root != p.config.ArchiveRoot || intent.Receipt.Target.HostUUID != p.sourceIdentity().HostUUID || intent.Receipt.Target.NodeID != p.sourceIdentity().ID {
		return nil, fmt.Errorf("original source intent/deadline required")
	}
	if e := archiveGuard(parent, check); e != nil {
		return nil, e
	}
	if d := time.Now().Add(p.worker.TransferTimeout); d.Before(deadline) {
		deadline = d
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	request := struct {
		Schema         int                                `json:"schema"`
		Target         BackupPolicyVerificationTarget     `json:"target"`
		Intent         store.BackupPolicyCheckpointIntent `json:"intent"`
		Journal        string                             `json:"journal"`
		CheckpointRoot string                             `json:"checkpoint_root"`
		ArchiveRoot    string                             `json:"archive_root"`
		DeadlineNS     int64                              `json:"deadline_ns"`
	}{1, p.target, intent, p.config.Journal, p.config.CheckpointRoot, p.config.ArchiveRoot, deadline.UnixNano()}
	raw, e := json.Marshal(request)
	if e != nil || len(raw) > 2<<20 {
		return nil, fmt.Errorf("source job request exceeds bound")
	}
	cmd := exec.CommandContext(ctx, p.config.Python, p.config.Script)
	if p.pythonCommand != nil {
		cmd = p.pythonCommand(ctx)
	} else {
		cmd.Env = []string{"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	}
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 2 * time.Second
	var output migrationWorkerOutput
	cmd.Stdout = &output
	if e = archiveGuard(ctx, check); e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, fmt.Errorf("source job could not start")
	}
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case e = <-finished:
			if e != nil {
				return nil, fmt.Errorf("source job failed; retain local/remote attempts")
			}
			if e = archiveGuard(ctx, check); e != nil {
				return nil, e
			}
			var descriptor policySourceDescriptor
			if decodePolicyJSON(output.Bytes(), &descriptor) != nil || descriptor.validate(intent) != nil {
				return nil, fmt.Errorf("source checkpoint descriptor invalid")
			}
			target := p.target
			target.SourceBindingSHA256 = descriptor.Binding
			var reader executor.BackupPolicyOutcomeProvider
			var e error
			if p.imported != nil {
				reader, e = NewImportedBackupPolicyOutcomeProvider(*p.imported, target, p.worker)
			} else {
				reader, e = NewLocalBackupPolicyOutcomeProvider(p.source, target, p.worker)
			}
			if e != nil {
				return nil, e
			}
			native := reader.(*nativePolicyOutcomeProvider)
			native.command = p.command
			native.checkpoint = &descriptor
			return reader, nil
		case <-ctx.Done():
			cancel()
			<-finished
			return nil, ctx.Err()
		case <-tick.C:
			if e = archiveGuard(ctx, check); e != nil {
				cancel()
				<-finished
				return nil, e
			}
		}
	}
}
