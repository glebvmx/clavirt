package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) migrationBinding(vm domain.VmRecord, spec ColdMigrateSpec) (store.MigrationBinding, error) {
	var b store.MigrationBinding
	c := e.ColdMigrateNodes
	if c == nil || e.ColdMigrateProbe == nil {
		return b, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseProbeRequired)})
	}
	if err := c.Validate(); err != nil {
		return b, err
	}
	if err := c.ValidateRoute(vm, spec.SourceNode, spec.DestNode); err != nil {
		return b, err
	}
	snap, err := e.ColdMigrateProbe(vm, spec.DestNode)
	if err != nil {
		return b, err
	}
	if err := PreflightColdMigrate(snap); err != nil {
		return b, err
	}
	if snap.Plan == nil || snap.Plan.SourceFingerprint == "" || snap.Plan.TransferBytes <= 0 || snap.SourceHostUUID != c.Source.HostUUID || snap.DestHostUUID != c.Destination.HostUUID {
		return b, migrationOwnershipError("migration source plan or physical node evidence missing")
	}
	if err := BindPlanToVM(*snap.Plan, vm); err != nil {
		return b, err
	}
	plan, err := json.Marshal(snap.Plan)
	if err != nil {
		return b, err
	}
	h := sha256.Sum256(plan)
	b = store.MigrationBinding{Schema: 1, VmID: vm.VmID, Name: vm.Name, LibvirtUUID: vm.LibvirtUUID, ExpectedVersion: spec.ExpectedVersion, SourceNode: c.Source.ID, SourceHostUUID: snap.SourceHostUUID, DestNode: c.Destination.ID, DestHostUUID: snap.DestHostUUID, DestRoot: c.Destination.StorageRoot, DestPool: c.Destination.StoragePool, PlanSHA256: hex.EncodeToString(h[:]), Plan: plan}
	return b, b.Validate()
}

func sameMigrationBinding(a, b store.MigrationBinding) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && string(x) == string(y)
}

// Keep one live owner from admission/resume through the complete protocol.
func (e *Executor) prepareBoundColdMigration(spec ColdMigrateSpec, execute bool) (domain.Operation, error) {
	request, err := json.Marshal(struct {
		Schema              string `json:"schema"`
		VmID                string `json:"vm_id"`
		DestNode            string `json:"dest_node"`
		SourceNode          string `json:"source_node"`
		ExpectedVersion     int    `json:"expected_version"`
		SourceDisksRetained bool   `json:"source_disks_retained"`
		AutoWipeSource      bool   `json:"auto_wipe_source"`
	}{"clavirt-migration-intent-v1", spec.VmID, spec.DestNode, spec.SourceNode, spec.ExpectedVersion, true, false})
	if err != nil {
		return domain.Operation{}, err
	}
	prior, err := e.Store.GetOperationByClientToken(spec.IdempotencyKey)
	if err == nil {
		if err = store.MatchExistingClientToken(prior, domain.OpColdMigrate, spec.VmID, string(request)); err != nil {
			return prior, err
		}
		if prior.Status == domain.OpSucceeded {
			return prior, nil
		}
		if prior.Stage != store.MigrationPrepared {
			return prior, migrationOwnershipError("legacy migration cannot acquire a new node binding")
		}
		if prior.Status != domain.OpBlocked && !execute {
			return prior, nil
		}
		return e.resumeMigrationPreparation(spec, prior, execute)
	}
	var pe *policy.Error
	if !errors.As(err, &pe) || pe.Code != domain.CodeNotFound {
		return domain.Operation{}, err
	}
	if execute && (e.ColdMigrateCopyFactory == nil || e.ColdMigrateDefinitionFactory == nil || e.ColdMigrateDefinitionSourceGuard == nil || e.ImportSource == nil) {
		return domain.Operation{}, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseTransportRequired)})
	}
	vm, err := e.Store.GetVM(spec.VmID)
	if err != nil {
		return domain.Operation{}, err
	}
	if vm.Version != spec.ExpectedVersion {
		return domain.Operation{}, &policy.Error{Code: domain.CodeOCC, Message: "migration expected version changed"}
	}
	b, err := e.migrationBinding(vm, spec)
	if err != nil {
		return domain.Operation{}, err
	}
	// Keep process liveness visible across the durable admission commit.
	e.liveMu.Lock()
	op, reused, err := e.Store.AdmitMigration(spec.IdempotencyKey, string(request), b)
	if err == nil && !reused {
		if e.liveOps == nil {
			e.liveOps = map[string]struct{}{}
		}
		e.liveOps[op.OperationID] = struct{}{}
	}
	e.liveMu.Unlock()
	if err != nil {
		return domain.Operation{}, err
	}
	if reused {
		return op, nil
	}
	defer e.endLive(op.OperationID)
	if e.FaultHold != nil {
		e.FaultHold("migration_after_admission")
	}
	// A pre-claim observation is not an admission token: repeat under the fence.
	fresh, err := e.migrationBinding(vm, spec)
	if err == nil && !sameMigrationBinding(b, fresh) {
		err = migrationOwnershipError("migration source plan changed across admission")
	}
	if err != nil {
		blocked, berr := e.Store.BlockMigrationPreparation(op.OperationID)
		if berr != nil {
			return op, berr
		}
		return blocked, err
	}
	return e.continueBoundColdMigration(op, execute)
}

func (e *Executor) resumeMigrationPreparation(spec ColdMigrateSpec, op domain.Operation, execute bool) (domain.Operation, error) {
	e.liveMu.Lock()
	if _, live := e.liveOps[op.OperationID]; live {
		e.liveMu.Unlock()
		return op, &policy.Error{Code: domain.CodeConflict, Message: "migration owner is still executing"}
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[op.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(op.OperationID)
	if op.Status == domain.OpRunning {
		return e.continueBoundColdMigration(op, execute)
	}
	b, err := e.Store.MigrationBinding(op.OperationID)
	if err != nil {
		return op, err
	}
	vm, err := e.Store.GetVM(spec.VmID)
	if err != nil {
		return op, err
	}
	if vm.Version != spec.ExpectedVersion {
		return op, &policy.Error{Code: domain.CodeOCC, Message: "migration resume version changed"}
	}
	staged, found, err := e.Store.MigrationStaging(op.OperationID)
	if err != nil {
		return op, err
	}
	if found {
		resumed, err := e.resumeStagedMigration(spec, op, vm, b, staged)
		if err != nil {
			return resumed, err
		}
		return e.continueBoundColdMigration(resumed, execute)
	}
	fresh, err := e.migrationBinding(vm, spec)
	if err != nil {
		return op, err
	}
	if !sameMigrationBinding(b, fresh) {
		return op, migrationOwnershipError("migration resume plan or physical node binding drifted")
	}
	resumed, err := e.Store.ResumeMigrationPreparation(op.OperationID, b)
	if err != nil {
		return op, err
	}
	return e.continueBoundColdMigration(resumed, execute)
}

// Caller owns the live lease. Phase methods keep their durable fence/receipt
// checks; no Reconcile or second executor request may claim a gap between them.
func (e *Executor) continueBoundColdMigration(op domain.Operation, execute bool) (domain.Operation, error) {
	if !execute {
		return op, nil
	}
	ctx := context.Background()
	manifest, err := e.copyPreparedColdMigration(ctx, op.OperationID, true)
	if err == nil {
		if e.FaultHold != nil {
			e.FaultHold("migration_after_copy")
		}
		_, err = e.definePreparedColdMigration(op.OperationID, manifest, true)
	}
	if err == nil {
		if e.FaultHold != nil {
			e.FaultHold("migration_after_define")
		}
		_, err = e.commitPreparedColdMigration(ctx, op.OperationID, true)
	}
	if err != nil {
		_, _ = e.Store.BlockMigrationPreparation(op.OperationID)
	}
	current, readErr := e.Store.GetOperation(op.OperationID)
	if err != nil {
		return current, err
	}
	return current, readErr
}
