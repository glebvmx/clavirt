package executor

import (
	"context"
	"encoding/json"
	"github.com/glebvmx/clavirt/internal/importvm"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdMigrateRollbackSpec struct {
	VmID                 string
	MigrationOperationID string
	IdempotencyKey       string
	ExpectedVersion      int
}

// RollbackColdMigration restores retained source ownership only before any B
// version/power progression and with unchanged full source/destination bytes.
// It never starts, undefines, deletes or overwrites either domain/resource set.
func (e *Executor) RollbackColdMigration(spec ColdMigrateRollbackSpec) (out domain.Operation, err error) {
	if strings.TrimSpace(spec.IdempotencyKey) == "" || strings.TrimSpace(spec.MigrationOperationID) == "" || spec.ExpectedVersion < 2 {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "rollback requires migration_operation_id, idempotency_key and committed destination version"}
	}
	if e.ColdMigrateRuntimeDisabled || e.ColdMigrateNodes == nil || e.ImportSource == nil || e.ColdMigrateDefinitionSourceGuard == nil || e.ColdMigrateDefinitionFactory == nil {
		return out, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseTransportRequired)})
	}
	if err = e.denyIfColdMigrateVM(spec.VmID, ""); err != nil {
		return out, err
	}
	b, err := e.authorizedMigrationBinding(spec.MigrationOperationID)
	if err != nil {
		return out, err
	}
	if b.VmID != spec.VmID {
		return out, migrationOwnershipError("rollback migration belongs to another VM")
	}
	owner, found, err := e.Store.MigrationOwnership(spec.MigrationOperationID)
	if err != nil {
		return out, err
	}
	if !found {
		return out, migrationOwnershipError("rollback requires a committed migration")
	}
	request := store.MigrationRollbackRequest{Schema: 1, VmID: spec.VmID, MigrationOperationID: spec.MigrationOperationID, ExpectedVersion: spec.ExpectedVersion}
	// Register the live owner atomically with admission visibility. A same-token
	// contender never runs host observation under another request's lease.
	e.liveMu.Lock()
	out, _, err = e.Store.AdmitMigrationRollback(spec.IdempotencyKey, request)
	if err != nil || out.Status == domain.OpSucceeded {
		e.liveMu.Unlock()
		return out, err
	}
	if _, live := e.liveOps[out.OperationID]; live {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "rollback owner is still executing"}
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[out.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(out.OperationID)
	defer func() {
		if err != nil {
			if blocked, blockErr := e.Store.BlockMigrationRollback(out.OperationID); blockErr == nil {
				out = blocked
			}
		}
	}()
	if e.FaultHold != nil {
		e.FaultHold("migration_rollback_after_admission")
	}
	ctx := context.Background()
	guard := func() error {
		if err := e.Store.CheckMigrationRollback(out.OperationID, spec.MigrationOperationID); err != nil {
			return err
		}
		return e.ColdMigrateDefinitionSourceGuard(owner.SourceVM, b)
	}
	if err = guard(); err != nil {
		return out, err
	}
	ready, found, err := e.Store.MigrationStaging(spec.MigrationOperationID)
	if err != nil {
		return out, err
	}
	if !found || ready.Manifest.Namespace != owner.Namespace {
		return out, migrationOwnershipError("rollback source seal changed")
	}
	plan, manifestSHA, paths, err := definitionPlan(b, spec.MigrationOperationID, ready.Manifest)
	if err != nil {
		return out, err
	}
	if manifestSHA != owner.Definition.ManifestSHA256 {
		return out, migrationOwnershipError("rollback selected manifest differs from committed owner")
	}
	_, refs, err := scopedDefinitionXML(plan, paths, spec.MigrationOperationID, b.PlanSHA256, manifestSHA)
	if err != nil {
		return out, err
	}
	hashSource := func() error {
		for _, f := range plan.Files {
			if err := guard(); err != nil {
				return err
			}
			sum, _, err := hashMigrationFile(ctx, f.SourceAbs, nil)
			if err != nil {
				return err
			}
			if ready.SourceSHA256[f.DestRel] == "" || sum != ready.SourceSHA256[f.DestRel] {
				return migrationOwnershipError("retained source bytes changed; reverse transfer/restore required")
			}
		}
		return nil
	}
	if err = hashSource(); err != nil {
		return out, err
	}
	node, err := e.recoveryNode(b)
	if err != nil {
		return out, err
	}
	defer node.Close()
	observe := func() error {
		obs, err := node.Observe(b.LibvirtUUID, b.Name)
		if err != nil {
			return err
		}
		if err = validateDefinitionObservation(obs, b, spec.MigrationOperationID, manifestSHA, refs); err != nil {
			return err
		}
		if shaText(obs.XML) != owner.Definition.DomainSHA256 {
			return migrationOwnershipError("rollback destination definition changed")
		}
		return nil
	}
	if err = observe(); err != nil {
		return out, err
	}
	for _, f := range ready.Manifest.Files {
		if err = guard(); err != nil {
			return out, err
		}
		name, nameErr := ColdMigrateDestinationObject(b.VmID, owner.Namespace, f.Rel)
		if nameErr != nil {
			return out, nameErr
		}
		if err = node.VerifyFile(name, f.Size, f.SHA256); err != nil {
			return out, err
		}
	}
	// Recheck retained source after potentially long remote verification. B is
	// durably fenced throughout; source cannot be powered through the B owner.
	if err = hashSource(); err != nil {
		return out, err
	}
	if err = node.CheckNetworks(plan.Networks); err != nil {
		return out, err
	}
	if err = node.CheckRuntime(plan.DomainXML); err != nil {
		return out, err
	}
	if err = observe(); err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	currentSource, discoveryErr := importvm.Discover(ctx, *e.ImportSource, b.LibvirtUUID)
	if discoveryErr != nil {
		return out, discoveryErr
	}
	freshPlan, planErr := ColdMigratePlanFromInventory(owner.SourceVM, currentSource, plan.DomainXML)
	if planErr != nil {
		return out, planErr
	}
	freshPlan.Networks = plan.Networks
	freshJSON, planErr := json.Marshal(freshPlan)
	if planErr != nil || shaText(string(freshJSON)) != b.PlanSHA256 {
		return out, migrationOwnershipError("rollback fresh source inventory differs from original plan")
	}
	freshInventory, marshalErr := json.Marshal(currentSource)
	if marshalErr != nil {
		return out, marshalErr
	}
	if err = guard(); err != nil {
		return out, err
	}
	if e.FaultHold != nil {
		e.FaultHold("migration_rollback_before_commit")
	}
	_, err = e.Store.CommitMigrationRollback(out.OperationID, spec.MigrationOperationID, store.MigrationRollbackProof{SourceInventory: freshInventory, Namespace: owner.Namespace, Definition: owner.Definition, SourceVerified: true, DestinationOff: true, DestinationVerified: true})
	if err != nil {
		return out, err
	}
	return e.Store.GetOperation(out.OperationID)
}
