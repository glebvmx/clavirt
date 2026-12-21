package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type restoreResolutionProvider struct {
	worker ColdMigrationWorkerConfig
	source executor.ColdMigrateDestination
	local  *LocalBackupSource
}

// Separate explicit opt-in; metadata/remote bytes only, no local archive or work
// directory is required to resolve a failed attempt safely.
func NewColdRestoreResolutionProvider(source executor.ColdMigrateDestination, worker ColdMigrationWorkerConfig) (executor.ColdRestoreResolutionProvider, error) {
	if err := source.CheckPKI(); err != nil {
		return nil, err
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	return &restoreResolutionProvider{worker: worker, source: source}, nil
}
func (p *restoreResolutionProvider) Resolve(ctx context.Context, b store.RestoreBinding, mode string, target *store.RestoreTargetReceipt, intent *store.RestoreDefinitionIntent, g func() error) (store.RestoreResolutionProof, error) {
	var out store.RestoreResolutionProof
	if err := b.Validate(); err != nil {
		return out, err
	}
	if b.CurrentOwner.SourceVM.NodeID != p.source.ID || b.CurrentOwner.HostUUID != p.source.HostUUID {
		return out, fmt.Errorf("restore resolver source repinned")
	}
	if err := archiveGuard(ctx, g); err != nil {
		return out, err
	}
	worker := coldWorkerNode{config: p.worker, dest: p.source}
	req := coldWorkerRequest{Method: "restore-resolve", VM: b.CurrentOwner.SourceVM, RestoreTarget: target, RestoreIntent: intent, RestoreMode: mode}
	if p.local != nil {
		worker.dest = executor.ColdMigrateDestination{}
		req.Method, req.LocalRestore = "restore-local-resolve", p.local
	}
	result, err := worker.call(ctx, req, nil, true)
	if err != nil {
		return out, err
	}
	if result.RestoreResolution == nil {
		return out, fmt.Errorf("restore resolution native proof absent")
	}
	out = *result.RestoreResolution
	if err = out.Validate(b, target, intent); err != nil {
		return out, err
	}
	return out, archiveGuard(ctx, g)
}

type restoreResolutionNode interface {
	restoreDefinitionNode
	VerifyRestoreOriginalResources(domain.VmRecord, store.RestoreDefinitionIntent) error
}
type restoreVerificationOnly struct{ restoreDefinitionNode }

func (n restoreVerificationOnly) DefineOnly(string) (string, error) {
	return "", fmt.Errorf("completion cannot define a domain")
}
func resolveRestoreDomain(node restoreResolutionNode, d executor.ColdMigrateDestination, vm domain.VmRecord, mode string, target *store.RestoreTargetReceipt, intent *store.RestoreDefinitionIntent) (store.RestoreResolutionProof, error) {
	if err := backupSourceBinding(d, vm); err != nil {
		return store.RestoreResolutionProof{}, err
	}
	return resolveRestoreDomainBound(node, d, vm, mode, target, intent)
}
func resolveRestoreDomainBound(node restoreResolutionNode, d executor.ColdMigrateDestination, vm domain.VmRecord, mode string, target *store.RestoreTargetReceipt, intent *store.RestoreDefinitionIntent) (store.RestoreResolutionProof, error) {
	var out store.RestoreResolutionProof
	if node == nil || backupSourceIdentity(d.ColdMigrateNodeIdentity, vm) != nil || (mode != store.RestoreComplete && mode != store.RestoreAbort) {
		return out, fmt.Errorf("restore resolution native binding invalid")
	}
	id, err := node.Identity()
	if err != nil || id != d.ColdMigrateNodeIdentity {
		return out, fmt.Errorf("restore resolution physical peer differs")
	}
	if target != nil && (target.NodeID != d.ID || target.HostUUID != d.HostUUID || target.Pool != d.StoragePool || target.Root != d.StorageRoot) {
		return out, fmt.Errorf("restore resolution target config differs")
	}
	if intent != nil && (target == nil || intent.TargetSHA256 != store.RestoreTargetSHA256(*target)) {
		return out, fmt.Errorf("restore resolution snapshot differs")
	}
	observe := func() (executor.BackupSourceObservation, error) {
		if err := checkRestorePeerScope(node, vm, target, intent); err != nil {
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
		if err = checkRestorePeerScope(node, vm, target, intent); err != nil {
			return o, err
		}
		return o, nil
	}
	current, err := observe()
	if err != nil {
		return out, err
	}
	if mode == store.RestoreComplete {
		if target == nil || intent == nil {
			return out, fmt.Errorf("complete requires original snapshot and target")
		}
		// The wrapper physically forbids redefine if the definition was rolled back
		// or never applied. Completion can only VERIFY an already defined target.
		facts, err := restoreOriginalNetworkFacts(*intent, target.DomainXML)
		if err != nil {
			return out, err
		}
		if _, err = defineRestoreDomainBound(restoreVerificationOnly{node}, d, vm, *target, *intent, facts); err != nil {
			return out, err
		}
		if err = node.VerifyRestoreOriginalResources(vm, *intent); err != nil {
			return out, err
		}
	} else if intent == nil {
		if err = store.VerifyRestoreOriginalInventory(store.RestoreBinding{CurrentOwner: store.BackupBinding{SourceVM: vm}}, current.DomainXML); err != nil {
			return out, err
		}
	} else {
		original := current.DomainXML == intent.DomainXML && current.MetadataSHA256 == intent.MetadataSHA256
		if !original {
			if err = store.CompareRestoreDefinitionXML(target.DomainXML, current.DomainXML); err != nil {
				return out, fmt.Errorf("abort current XML neither original nor owned target: %w", err)
			}
		}
		if err = node.VerifyRestoreOriginalResources(vm, *intent); err != nil {
			return out, err
		}
		if !original {
			facts, err := restoreOriginalNetworkFacts(*intent, intent.DomainXML)
			if err != nil {
				return out, err
			}
			if err = node.CheckNetworks(facts); err != nil {
				return out, err
			}
			if err = node.CheckRuntime(intent.DomainXML); err != nil {
				return out, err
			}
			before, err := observe()
			if err != nil {
				return out, err
			}
			if before.MetadataSHA256 != current.MetadataSHA256 {
				return out, fmt.Errorf("abort target changed before rollback")
			}
			uuid, err := node.DefineOnly(intent.DomainXML)
			if err != nil {
				return out, err
			}
			if uuid != vm.LibvirtUUID {
				return out, fmt.Errorf("abort restored another UUID")
			}
		}
	}
	after, err := observe()
	if err != nil {
		return out, err
	}
	if mode == store.RestoreComplete {
		if err = store.CompareRestoreDefinitionXML(target.DomainXML, after.DomainXML); err != nil {
			return out, err
		}
	} else if intent != nil {
		if after.DomainXML != intent.DomainXML || after.MetadataSHA256 != intent.MetadataSHA256 {
			return out, fmt.Errorf("abort original definition/resources not fully restored")
		}
	} else if err = store.VerifyRestoreOriginalInventory(store.RestoreBinding{CurrentOwner: store.BackupBinding{SourceVM: vm}}, after.DomainXML); err != nil {
		return out, err
	}
	if intent != nil {
		if err = node.VerifyRestoreOriginalResources(vm, *intent); err != nil {
			return out, err
		}
	}
	final, err := observe()
	if err != nil {
		return out, err
	}
	if final.MetadataSHA256 != after.MetadataSHA256 {
		return out, fmt.Errorf("resolution native state changed during verification")
	}
	raw, _ := json.Marshal(final)
	out = store.RestoreResolutionProof{Schema: 1, Mode: mode, DomainXML: final.DomainXML, MetadataSHA256: final.MetadataSHA256, NativeJSON: raw, OriginalResourcesVerified: true, TargetBytesVerified: mode == store.RestoreComplete}
	if target != nil {
		out.TargetSHA256 = store.RestoreTargetSHA256(*target)
	}
	if intent != nil {
		out.IntentSHA256 = store.RestoreDefinitionIntentSHA256(*intent)
	}
	return out, nil
}
func restoreOriginalNetworkFacts(i store.RestoreDefinitionIntent, domainXML string) ([]executor.ColdMigrateNetworkFact, error) {
	var original executor.BackupSourceObservation
	if err := json.Unmarshal(i.NativeJSON, &original); err != nil {
		return nil, err
	}
	return executor.CollectColdMigrateNetworks(domainXML, func(kind, name string) (string, error) {
		for _, n := range original.Networks {
			if kind == "network" && n.Name == name {
				return n.XML, nil
			}
		}
		return "", fmt.Errorf("original network proof unavailable")
	})
}

// Independent original-resource metadata view, never a claim that the currently
// defined domain still contains its old XML. Native caller checks real XML/power
// and peer exclusion separately around this read-only comparison.
func verifyRestoreOriginalResourceView(d executor.ColdMigrateDestination, vm domain.VmRecord, i store.RestoreDefinitionIntent, reader backupSourceReader) error {
	if err := backupSourceBinding(d, vm); err != nil {
		return err
	}
	return verifyRestoreOriginalResourceViewBound(d, vm, i, reader)
}
func verifyRestoreOriginalResourceViewBound(d executor.ColdMigrateDestination, vm domain.VmRecord, i store.RestoreDefinitionIntent, reader backupSourceReader) error {
	if err := backupSourceIdentity(d.ColdMigrateNodeIdentity, vm); err != nil {
		return err
	}
	var original executor.BackupSourceObservation
	if err := json.Unmarshal(i.NativeJSON, &original); err != nil {
		return err
	}
	if _, err := validateBackupSourceResponse(d, vm, &original); err != nil {
		return err
	}
	observe := reader.observe
	if observe == nil {
		return fmt.Errorf("original resource observer absent")
	}
	reader.observe = func(uuid, name string) (executor.ColdMigrateDefinitionObservation, error) {
		o, err := observe(uuid, name)
		if err != nil {
			return o, err
		}
		o.XML = i.DomainXML
		return o, nil
	}
	view, err := collectBackupSourceMetadata(d, vm, reader)
	if err != nil {
		return err
	}
	if view.MetadataSHA256 != i.MetadataSHA256 {
		return fmt.Errorf("retained original resource metadata changed")
	}
	return nil
}
