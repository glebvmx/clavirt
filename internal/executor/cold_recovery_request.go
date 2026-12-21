package executor

import (
	"context"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Initial request ONLY binds/fences the old owner. Later phases are explicit;
// immutable destination paths/identity come solely from server configuration.
func (e *Executor) ExecuteColdRecovery(ctx context.Context, spec ColdRestoreSpec, action string) (domain.Operation, error) {
	var op domain.Operation
	if err := e.authorizeColdRestore(""); err != nil {
		return op, err
	}
	if e.ColdRecoveryDestination == nil {
		return op, &policy.Error{Code: domain.CodePolicyDeny, Message: "independent recovery is not configured"}
	}
	if spec.VMID == "" || spec.ExpectedVersion < 1 || spec.BackupOperationID == "" || spec.IdempotencyKey == "" {
		return op, &policy.Error{Code: domain.CodeUsage, Message: "recovery VM/version/backup/key required"}
	}
	switch action {
	case "", "seal-source", "retire-target", "prepare", "stage", "copy", "define", "complete", "abort":
	default:
		return op, &policy.Error{Code: domain.CodeUsage, Message: "unknown recovery action"}
	}
	if err := ctx.Err(); err != nil {
		return op, err
	}
	prior, err := e.Store.GetOperationByClientToken(spec.IdempotencyKey)
	if isNotFound(err) {
		if action != "" {
			return op, &policy.Error{Code: domain.CodeNotFound, Message: "recovery intent missing"}
		}
		if e.ColdRestoreArtifacts == nil {
			return op, migrationOwnershipError("recovery source identity unavailable")
		}
		v, err := e.Store.GetVM(spec.VMID)
		if err != nil {
			return op, err
		}
		if err = e.authorizeColdRestore(v.LibvirtUUID); err != nil {
			return op, err
		}
		source, err := e.ColdRestoreArtifacts.SourceIdentity(ctx, v)
		if err != nil {
			return op, err
		}
		op, _, _, err = e.Store.AdmitColdRecovery(spec.IdempotencyKey, spec.VMID, spec.ExpectedVersion, spec.BackupOperationID, source.ID, source.HostUUID, *e.ColdRecoveryDestination)
		return op, err
	}
	if err != nil {
		return op, err
	}
	b, err := e.Store.RestoreBinding(prior.OperationID)
	if err != nil {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "token is not a recovery intent"}
	}
	p, err := e.Store.RestoreRecoveryPlan(prior.OperationID)
	if err != nil {
		return op, err
	}
	if prior.OpType != domain.OpColdRestore || prior.VmID != spec.VMID || b.CurrentOwner.SourceVM.Version != spec.ExpectedVersion || b.BackupOperationID != spec.BackupOperationID || p.Destination != *e.ColdRecoveryDestination {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "recovery token/configuration intent differs"}
	}
	if err = e.authorizeColdRestore(b.CurrentOwner.SourceVM.LibvirtUUID); err != nil {
		return op, err
	}
	if action == "" {
		return prior, nil
	}
	if prior.Status == domain.OpSucceeded || prior.Status == domain.OpResolved {
		same := action == "complete" && prior.Status == domain.OpSucceeded || action == "abort" && prior.Status == domain.OpResolved
		if !same {
			return prior, &policy.Error{Code: domain.CodeConflict, Message: "recovery is terminal in another direction"}
		}
	}
	switch action {
	case "retire-target":
		_, err = e.RetireColdRecoveryTarget(ctx, prior.OperationID)
	case "seal-source":
		_, err = e.SealColdRecoverySource(ctx, prior.OperationID)
	case "prepare":
		_, err = e.PrepareColdRecoveryInputs(ctx, prior.OperationID, e.ColdRecoveryInputs, false)
	case "stage":
		_, err = e.PrepareColdRecoveryTarget(ctx, prior.OperationID, e.ColdRecoveryTarget, false)
	case "copy":
		err = e.UploadColdRecoveryTarget(ctx, prior.OperationID, e.ColdRecoveryTransfer, true)
	case "define":
		_, err = e.DefineColdRecoveryTarget(ctx, prior.OperationID, e.ColdRecoveryDefinition)
	case "complete", "abort":
		_, err = e.ResolveColdRecovery(ctx, prior.OperationID, action, e.ColdRecoveryResolver)
	}
	current, readErr := e.Store.GetOperation(prior.OperationID)
	if readErr != nil {
		return prior, readErr
	}
	return current, err
}
