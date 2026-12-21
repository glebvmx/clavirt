package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) recoveryNode(b store.MigrationBinding) (ColdMigrateDefinitionNode, error) {
	c := e.ColdMigrateNodes
	if c == nil || e.ColdMigrateDefinitionFactory == nil {
		return nil, migrationOwnershipError("recovery destination observer unavailable")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if b.SourceNode != c.Source.ID || b.SourceHostUUID != c.Source.HostUUID || b.DestNode != c.Destination.ID || b.DestHostUUID != c.Destination.HostUUID || b.DestRoot != c.Destination.StorageRoot || b.DestPool != c.Destination.StoragePool {
		return nil, migrationOwnershipError("recovery config differs from original binding")
	}
	node, err := e.ColdMigrateDefinitionFactory(c.Destination)
	if err != nil {
		return nil, fmt.Errorf("recovery destination unavailable")
	}
	if node == nil {
		return nil, fmt.Errorf("recovery destination observer missing")
	}
	id, err := node.Identity()
	if err != nil || id.ID != b.DestNode || id.HostUUID != b.DestHostUUID || id.HostUUID == b.SourceHostUUID {
		_ = node.Close()
		return nil, migrationOwnershipError("recovery destination physical identity mismatched")
	}
	var plan ColdMigratePlan
	if err := json.Unmarshal(b.Plan, &plan); err != nil {
		_ = node.Close()
		return nil, err
	}
	if err := node.CheckNetworks(plan.Networks); err != nil {
		_ = node.Close()
		return nil, err
	}
	if err := node.CheckRuntime(plan.DomainXML); err != nil {
		_ = node.Close()
		return nil, err
	}
	return node, nil
}

// Caller holds the operation's live owner. The generic pre-copy collision probe
// is not used to reinterpret a journal-owned post-copy namespace as foreign.
func (e *Executor) resumeStagedMigration(spec ColdMigrateSpec, op domain.Operation, vm domain.VmRecord, b store.MigrationBinding, r ColdMigrateStagingReceipt) (domain.Operation, error) {
	if e.ColdMigrateDefinitionSourceGuard == nil || e.ImportSource == nil {
		return op, migrationOwnershipError("recovery source observer missing")
	}
	if e.ColdMigrateNodes == nil {
		return op, migrationOwnershipError("recovery node config missing")
	}
	if filepath.Dir(r.Directory) != filepath.Join(e.GCRoot, migrationPrivateStaging) {
		return op, migrationOwnershipError("recovery staging storage root changed")
	}
	if err := e.ColdMigrateNodes.ValidateRoute(vm, spec.SourceNode, spec.DestNode); err != nil {
		return op, err
	}
	if err := e.ColdMigrateDefinitionSourceGuard(vm, b); err != nil {
		return op, err
	}
	abandoned, err := e.Store.MigrationAttemptIsAbandoned(op.OperationID, r.Manifest.Namespace)
	if err != nil {
		return op, err
	}
	unknown := abandoned
	if !abandoned {
		for _, f := range r.Manifest.Files {
			p, err := e.Store.MigrationUpload(op.OperationID, r.Manifest.Namespace, f.Rel)
			if err != nil {
				return op, err
			}
			unknown = unknown || (p.Started && !p.Verified)
		}
	}
	if !unknown {
		p, err := importvm.Discover(context.Background(), *e.ImportSource, b.LibvirtUUID)
		if err != nil {
			return op, err
		}
		if err = verifyMigrationStaging(context.Background(), e.GCRoot, op.OperationID, b, p, r); err != nil {
			return op, err
		}
	} else {
		var plan ColdMigratePlan
		if err = json.Unmarshal(b.Plan, &plan); err != nil {
			return op, err
		}
		for _, f := range plan.Files {
			sum, _, err := hashMigrationFile(context.Background(), f.SourceAbs, nil)
			if err != nil {
				return op, err
			}
			if sum != r.SourceSHA256[f.DestRel] {
				return op, migrationOwnershipError("replacement source bytes changed")
			}
		}
	}
	node, err := e.recoveryNode(b)
	if err != nil {
		return op, err
	}
	defer node.Close()
	obs, err := node.Observe(b.LibvirtUUID, b.Name)
	if err != nil {
		return op, err
	}
	proof := store.MigrationRecoveryProof{Namespace: r.Manifest.Namespace, HostUUID: b.DestHostUUID, DefinitionAbsent: !obs.Present, Replace: unknown}
	if obs.Present {
		if unknown {
			return op, migrationOwnershipError("uncertain attempt has a destination definition")
		}
		_, manifestSHA, paths, err := definitionPlan(b, op.OperationID, r.Manifest)
		if err != nil {
			return op, err
		}
		var plan ColdMigratePlan
		if err = json.Unmarshal(b.Plan, &plan); err != nil {
			return op, err
		}
		_, refs, err := scopedDefinitionXML(plan, paths, op.OperationID, b.PlanSHA256, manifestSHA)
		if err != nil {
			return op, err
		}
		if err = validateDefinitionObservation(obs, b, op.OperationID, manifestSHA, refs); err != nil {
			return op, err
		}
		done, err := e.Store.MigrationCopyIsVerified(op.OperationID, r.Manifest.Namespace)
		if err != nil {
			return op, err
		}
		if !done {
			return op, migrationOwnershipError("owned definition lacks a verified copy")
		}
		proof.DefinitionOwnedOff = true
	} else {
		if _, defined, err := e.Store.MigrationDefinition(op.OperationID); err != nil {
			return op, err
		} else if defined {
			return op, migrationOwnershipError("recorded destination definition disappeared")
		}
	}
	if !unknown {
		for _, f := range r.Manifest.Files {
			p, err := e.Store.MigrationUpload(op.OperationID, r.Manifest.Namespace, f.Rel)
			if err != nil {
				return op, err
			}
			if p.Verified {
				name, _ := ColdMigrateDestinationObject(b.VmID, r.Manifest.Namespace, f.Rel)
				if err = node.VerifyFile(name, f.Size, f.SHA256); err != nil {
					return op, err
				}
			}
		}
	}
	if err = e.ColdMigrateDefinitionSourceGuard(vm, b); err != nil {
		return op, err
	}
	return e.Store.ResumeMigrationOwnedAttempt(op.OperationID, b, proof)
}

func (e *Executor) requireRecoveryDestinationAbsent(b store.MigrationBinding) error {
	node, err := e.recoveryNode(b)
	if err != nil {
		return err
	}
	defer node.Close()
	obs, err := node.Observe(b.LibvirtUUID, b.Name)
	if err != nil {
		return err
	}
	if obs.Present {
		return migrationOwnershipError("replacement destination is not absent")
	}
	return nil
}
