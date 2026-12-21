package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type coldRecoveryResolver struct {
	handoff *RecoveryHandoffPin
	source  executor.ColdMigrateDestination
	worker  ColdMigrationWorkerConfig
}

func NewColdRecoveryResolver(source executor.ColdMigrateDestination, worker ColdMigrationWorkerConfig) (executor.ColdRecoveryResolutionProvider, error) {
	if err := source.Validate(); err != nil {
		return nil, err
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	return &coldRecoveryResolver{source: source, worker: worker}, nil
}
func (p *coldRecoveryResolver) ResolveRecovery(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, mode string, input *store.RestoreRecoveryInputs, target *store.RestoreTargetReceipt, intent *store.RecoveryDefinitionIntent, g func() error) (store.RecoveryResolutionProof, error) {
	var out store.RecoveryResolutionProof
	if err := plan.Validate(plan.OperationID, b); err != nil {
		return out, err
	}
	if p.source.ID != b.CurrentOwner.SourceVM.NodeID || p.source.HostUUID != b.CurrentOwner.HostUUID {
		return out, fmt.Errorf("recovery source resolver repinned")
	}
	if err := archiveGuard(ctx, g); err != nil {
		return out, err
	}
	// No archive/work access: even early or corrupt/partial recovery can abort
	// after native source preservation and target absence/owned-cold proof.
	c := backupArchiveCollector{node: p.source, source: workerArchiveSource{p.worker, p.source}}
	var before executor.BackupSourceObservation
	var h store.RecoverySourceHandoff
	var err error
	if p.handoff != nil {
		if mode != store.RestoreComplete {
			return out, fmt.Errorf("sealed handoff cannot abort to old owner")
		}
		h, err = p.handoff.read(ctx, plan, b, g)
		if err == nil {
			err = json.Unmarshal(h.SourceNativeJSON, &before)
		}
	} else {
		before, err = c.observe(ctx, b.CurrentOwner)
	}
	if err != nil {
		return out, err
	}
	if input != nil && before.MetadataSHA256 != input.Artifacts.CurrentMetadataSHA256 {
		return out, fmt.Errorf("recovery original source metadata changed")
	}
	var networks []executor.ColdMigrateNetworkFact
	if mode == store.RestoreComplete && target != nil {
		networks, err = executor.CollectColdMigrateNetworks(target.DomainXML, func(kind, name string) (string, error) {
			for _, n := range before.Networks {
				if kind == "network" && n.Name == name {
					return n.XML, nil
				}
			}
			return "", fmt.Errorf("source network proof absent")
		})
		if err != nil {
			return out, err
		}
	}
	n := coldWorkerNode{config: p.worker}
	r, err := n.call(ctx, coldWorkerRequest{Method: "recovery-local-resolve", RecoveryResolution: &recoveryResolutionRequest{plan, b, mode, input, target, intent}, Networks: networks}, nil, true)
	if err != nil {
		return out, err
	}
	if r.RecoveryResolution == nil {
		return out, fmt.Errorf("recovery native resolution absent")
	}
	var after executor.BackupSourceObservation
	if p.handoff != nil {
		h, err = p.handoff.read(ctx, plan, b, g)
		if err == nil {
			err = json.Unmarshal(h.SourceNativeJSON, &after)
		}
	} else {
		after, err = c.observe(ctx, b.CurrentOwner)
	}
	if err != nil {
		return out, err
	}
	if after.MetadataSHA256 != before.MetadataSHA256 {
		return out, fmt.Errorf("source changed during recovery resolution")
	}
	out = *r.RecoveryResolution
	out.SourceNativeJSON, _ = json.Marshal(after)
	if p.handoff != nil {
		out.Schema = 2
		out.HandoffSHA256 = p.handoff.SHA256
		out.SourceNativeJSON = h.SourceNativeJSON
	}
	if err = out.Validate(plan, b, input, target, intent); err != nil {
		return store.RecoveryResolutionProof{}, err
	}
	return out, archiveGuard(ctx, g)
}
