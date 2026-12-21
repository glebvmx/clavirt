package libvirtbackend

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

func NewColdRestoreDefinitionArtifacts(source executor.ColdMigrateDestination, host executor.ColdMigrateNodeIdentity, archiveRoot, workDirectory, stagingRoot string, worker ColdMigrationWorkerConfig) (executor.ColdRestoreArtifactProvider, error) {
	provider, err := NewColdRestoreTransferArtifacts(source, host, archiveRoot, workDirectory, stagingRoot, worker)
	if err != nil {
		return nil, err
	}
	p := provider.(*restoreArtifactProvider)
	p.definitionWorker = &worker
	return p, nil
}
func (p *restoreArtifactProvider) RestoreDefinitionEnabled() bool { return p.definitionWorker != nil }

type restoreDefinitionLease struct {
	files     *restoreArtifactLease
	artifacts store.RestoreArtifactReceipt
	target    store.RestoreTargetReceipt
	worker    coldWorkerNode
	local     *LocalBackupSource
}

func (p *restoreArtifactProvider) OpenDefinition(ctx context.Context, b store.RestoreBinding, a store.RestoreArtifactReceipt, r store.RestoreTargetReceipt, g func() error) (executor.ColdRestoreDefinitionLease, error) {
	if !p.RestoreDefinitionEnabled() {
		return nil, fmt.Errorf("restore definition explicitly disabled")
	}
	if err := r.Validate(r.OperationID, b, a); err != nil {
		return nil, err
	}
	if err := archiveGuard(ctx, g); err != nil {
		return nil, err
	}
	if b.Archive.Target != p.archive.target || b.CapturedSource.SourceVM.NodeID != p.archive.node.ID || b.CurrentOwner.SourceVM.NodeID != p.archive.node.ID || b.CurrentOwner.HostUUID != p.archive.node.HostUUID || r.Pool != p.archive.node.StoragePool || r.Root != p.archive.node.StorageRoot {
		return nil, fmt.Errorf("restore definition config repinned")
	}
	// Native current XML may already be the target after a lost define reply.
	// Do not reuse the artifact-only Open/Verify old-metadata equality check.
	l := &restoreArtifactLease{provider: p, binding: b, currentMetadata: a.CurrentMetadataSHA256}
	if err := l.openFiles(); err != nil {
		l.Close()
		return nil, err
	}
	worker := coldWorkerNode{config: *p.definitionWorker, dest: p.archive.node}
	if p.archive.local != nil {
		worker.dest = executor.ColdMigrateDestination{}
	}
	return &restoreDefinitionLease{files: l, artifacts: a, target: r, worker: worker, local: p.archive.local}, nil
}
func (l *restoreDefinitionLease) Close() error { return l.files.Close() }
func (l *restoreDefinitionLease) VerifyInputs(ctx context.Context, g func() error) error {
	ctx, cancel := context.WithTimeout(ctx, l.files.provider.timeout)
	defer cancel()
	proof, err := l.files.verifyFiles(ctx, g)
	if err != nil {
		return err
	}
	// This is comparison with the journal's original proof, NOT a fresh original
	// physical metadata claim. The worker independently classifies current XML.
	proof.CurrentMetadataSHA256 = l.artifacts.CurrentMetadataSHA256
	if store.RestoreArtifactsSHA256(proof) != store.RestoreArtifactsSHA256(l.artifacts) {
		return fmt.Errorf("restore definition input proof changed")
	}
	if err = l.files.verifyTargetFiles(ctx, l.artifacts, l.target, g); err != nil {
		return err
	}
	return archiveGuard(ctx, g)
}
func (l *restoreDefinitionLease) OriginalSnapshot(ctx context.Context, g func() error) (store.RestoreDefinitionIntent, error) {
	var out store.RestoreDefinitionIntent
	if err := archiveGuard(ctx, g); err != nil {
		return out, err
	}
	observed, err := l.files.provider.archive.observe(ctx, l.files.binding.CurrentOwner)
	if err != nil {
		return out, err
	}
	if observed.MetadataSHA256 != l.artifacts.CurrentMetadataSHA256 {
		return out, fmt.Errorf("original current metadata changed before definition intent")
	}
	raw, _ := json.Marshal(observed)
	out = store.RestoreDefinitionIntent{Schema: 1, TargetSHA256: store.RestoreTargetSHA256(l.target), MetadataSHA256: observed.MetadataSHA256, DomainXML: observed.DomainXML, NativeJSON: raw}
	if err = out.Validate(l.files.binding, l.artifacts, l.target); err != nil {
		return out, err
	}
	return out, archiveGuard(ctx, g)
}
func (l *restoreDefinitionLease) Define(ctx context.Context, i store.RestoreDefinitionIntent, g func() error) (store.RestoreDefinitionReceipt, error) {
	var out store.RestoreDefinitionReceipt
	if err := i.Validate(l.files.binding, l.artifacts, l.target); err != nil {
		return out, err
	}
	if err := archiveGuard(ctx, g); err != nil {
		return out, err
	}
	var captured archiveProof
	if err := archiveReadJSON(l.files.archive, "OWNERPROOF.json", &captured); err != nil {
		return out, err
	}
	facts, err := executor.CollectColdMigrateNetworks(l.target.DomainXML, func(kind, name string) (string, error) {
		for _, n := range captured.Source.Networks {
			if kind == "network" && n.Name == name {
				return n.XML, nil
			}
		}
		return "", fmt.Errorf("restore captured network missing")
	})
	if err != nil {
		return out, err
	}
	req := coldWorkerRequest{Method: "restore-define", VM: l.files.binding.CurrentOwner.SourceVM, RestoreTarget: &l.target, RestoreIntent: &i, Networks: facts}
	if l.local != nil {
		req.Method, req.LocalRestore = "restore-local-define", l.local
	}
	result, err := l.worker.call(ctx, req, nil, true)
	if err != nil {
		return out, err
	}
	if result.RestoreDefinition == nil {
		return out, fmt.Errorf("restore definition worker proof missing")
	}
	out = *result.RestoreDefinition
	if err = out.Validate(i, l.target); err != nil {
		return out, err
	}
	return out, archiveGuard(ctx, g)
}

// Narrow native composition, with no start/destroy/undefine or volume mutation.
// The complete logical owner fence stays in the parent executor/journal.
type restoreDefinitionNode interface {
	Identity() (executor.ColdMigrateNodeIdentity, error)
	ObserveBackupSource(domain.VmRecord) (executor.BackupSourceObservation, error)
	ExclusiveRestoreDomain(string) error
	CheckRestorePeerIsolation(domain.VmRecord, []string) error
	VerifyFile(string, int64, string) error
	CheckNetworks([]executor.ColdMigrateNetworkFact) error
	CheckRuntime(string) error
	DefineOnly(string) (string, error)
}

func defineRestoreDomain(node restoreDefinitionNode, d executor.ColdMigrateDestination, vm domain.VmRecord, r store.RestoreTargetReceipt, i store.RestoreDefinitionIntent, networks []executor.ColdMigrateNetworkFact) (store.RestoreDefinitionReceipt, error) {
	if err := backupSourceBinding(d, vm); err != nil {
		return store.RestoreDefinitionReceipt{}, err
	}
	return defineRestoreDomainBound(node, d, vm, r, i, networks)
}

// Called only after the remote TLS or explicit local source binding was checked.
func defineRestoreDomainBound(node restoreDefinitionNode, d executor.ColdMigrateDestination, vm domain.VmRecord, r store.RestoreTargetReceipt, i store.RestoreDefinitionIntent, networks []executor.ColdMigrateNetworkFact) (store.RestoreDefinitionReceipt, error) {
	var out store.RestoreDefinitionReceipt
	if node == nil || backupSourceIdentity(d.ColdMigrateNodeIdentity, vm) != nil || r.NodeID != d.ID || r.HostUUID != d.HostUUID || r.Root != d.StorageRoot || r.Pool != d.StoragePool || i.Schema != 1 || i.TargetSHA256 != store.RestoreTargetSHA256(r) || i.MetadataSHA256 == "" || len(r.Files) == 0 {
		return out, fmt.Errorf("restore native definition binding invalid")
	}
	var guest struct {
		Name string `xml:"name"`
		UUID string `xml:"uuid"`
	}
	if xml.Unmarshal([]byte(r.DomainXML), &guest) != nil || guest.Name != vm.LibvirtName || guest.UUID != vm.LibvirtUUID {
		return out, fmt.Errorf("restore target XML identity differs from current owner")
	}
	identity, err := node.Identity()
	if err != nil || identity != d.ColdMigrateNodeIdentity {
		return out, fmt.Errorf("restore native physical identity differs")
	}
	namespace, err := (store.MigrationTransferManifest{Namespace: r.Namespace}).NamespaceKey(r.OperationID)
	if err != nil || namespace != r.Namespace || namespace == "" {
		return out, fmt.Errorf("restore native namespace invalid")
	}
	paths := map[string]string{}
	for _, f := range r.Files {
		name, err := store.MigrationDestinationObject(vm.VmID, namespace, f.WorkPath)
		if err != nil || name != f.Name || paths[f.SourcePath] != "" || f.Bytes <= 0 {
			return out, fmt.Errorf("restore native file mapping invalid")
		}
		paths[f.SourcePath] = filepath.Join(r.Root, f.Name)
	}
	expected, err := executor.RestoreTargetDefinitionXML(r.CapturedDomainXML, paths, r.OperationID, r.ArtifactsSHA256, store.RestoreTargetFilesSHA256(r))
	if err != nil || expected != r.DomainXML || archiveHash([]byte(expected)) != r.DomainSHA256 {
		return out, fmt.Errorf("restore native XML is not the sealed target")
	}
	observe := func() (executor.BackupSourceObservation, error) {
		if err := checkRestorePeerScope(node, vm, &r, &i); err != nil {
			return executor.BackupSourceObservation{}, err
		}
		o, err := node.ObserveBackupSource(vm)
		if err != nil {
			return o, err
		}
		o, err = validateBackupSourceResponse(d, vm, &o)
		if err != nil {
			return o, err
		}
		if err = checkRestorePeerScope(node, vm, &r, &i); err != nil {
			return o, err
		}
		return o, nil
	}
	current, err := observe()
	if err != nil {
		return out, err
	}
	original := current.DomainXML == i.DomainXML && current.MetadataSHA256 == i.MetadataSHA256
	if !original {
		if err = store.CompareRestoreDefinitionXML(r.DomainXML, current.DomainXML); err != nil {
			return out, fmt.Errorf("restore current domain is neither original nor owned target: %w", err)
		}
	}
	// Readiness and all exact remote bytes are mandatory even on replay.
	if err = node.CheckNetworks(networks); err != nil {
		return out, err
	}
	if err = node.CheckRuntime(r.DomainXML); err != nil {
		return out, err
	}
	for _, f := range r.Files {
		if err = node.VerifyFile(f.Name, f.Bytes, f.SHA256); err != nil {
			return out, err
		}
	}
	again, err := observe()
	if err != nil {
		return out, err
	}
	if current.MetadataSHA256 != again.MetadataSHA256 || current.DomainXML != again.DomainXML {
		return out, fmt.Errorf("restore domain changed before definition")
	}
	if original {
		for _, old := range current.Files {
			for _, f := range r.Files {
				if old.SourcePath == filepath.Join(r.Root, f.Name) {
					return out, fmt.Errorf("restore target aliases original data")
				}
			}
		}
		uuid, err := node.DefineOnly(r.DomainXML)
		if err != nil {
			return out, err
		}
		if uuid != vm.LibvirtUUID {
			return out, fmt.Errorf("restore define returned another UUID")
		}
	}
	after, err := observe()
	if err != nil {
		return out, err
	}
	if err = store.CompareRestoreDefinitionXML(r.DomainXML, after.DomainXML); err != nil {
		return out, err
	}
	for _, f := range r.Files {
		if err = node.VerifyFile(f.Name, f.Bytes, f.SHA256); err != nil {
			return out, err
		}
	}
	final, err := observe()
	if err != nil {
		return out, err
	}
	if final.MetadataSHA256 != after.MetadataSHA256 {
		return out, fmt.Errorf("restore defined target changed during verification")
	}
	out = store.RestoreDefinitionReceipt{Schema: 1, TargetSHA256: store.RestoreTargetSHA256(r), IntentSHA256: store.RestoreDefinitionIntentSHA256(i), DomainXML: final.DomainXML, DomainSHA256: archiveHash([]byte(final.DomainXML))}
	return out, out.Validate(i, r)
}
