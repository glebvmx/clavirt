package executor

import (
	"context"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// ExecuteColdRestore binds every explicit phase to the original client intent.
// Ordinary replay reads only the journal, even after VM version/files change.
func (e *Executor) ExecuteColdRestore(ctx context.Context, spec ColdRestoreSpec, action string) (domain.Operation, error) {
	var op domain.Operation
	if err := e.authorizeColdRestore(""); err != nil {
		return op, err
	}
	if spec.VMID == "" || spec.ExpectedVersion < 1 || spec.BackupOperationID == "" || spec.IdempotencyKey == "" {
		return op, &policy.Error{Code: domain.CodeUsage, Message: "restore VM/version/backup/key required"}
	}
	switch action {
	case "", "resume", "define", "complete", "abort":
	default:
		return op, &policy.Error{Code: domain.CodeUsage, Message: "unknown restore action"}
	}
	if err := ctx.Err(); err != nil {
		return op, err
	}
	prior, err := e.Store.GetOperationByClientToken(spec.IdempotencyKey)
	if isNotFound(err) {
		if action != "" {
			return op, &policy.Error{Code: domain.CodeNotFound, Message: "restore intent missing"}
		}
		r, err := e.UploadColdRestoreTarget(ctx, spec, false)
		return r.Operation, err
	}
	if err != nil {
		return op, err
	}
	b, err := e.Store.RestoreBinding(prior.OperationID)
	if err != nil {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "token is not a restore intent"}
	}
	if prior.OpType != domain.OpColdRestore || prior.VmID != spec.VMID || b.CurrentOwner.SourceVM.VmID != spec.VMID || b.CurrentOwner.SourceVM.Version != spec.ExpectedVersion || b.BackupOperationID != spec.BackupOperationID {
		return op, &policy.Error{Code: domain.CodeConflict, Message: "restore token intent differs"}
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
			return prior, &policy.Error{Code: domain.CodeConflict, Message: "restore is terminal in another direction"}
		}
	}
	switch action {
	case "resume":
		r, err := e.UploadColdRestoreTarget(ctx, spec, true)
		return r.Operation, err
	case "define":
		_, err = e.DefinePreparedColdRestore(ctx, prior.OperationID)
	case "complete":
		_, err = e.CompleteColdRestore(ctx, prior.OperationID)
	case "abort":
		_, err = e.AbortColdRestore(ctx, prior.OperationID)
	}
	current, readErr := e.Store.GetOperation(prior.OperationID)
	if readErr != nil {
		return prior, readErr
	}
	return current, err
}
