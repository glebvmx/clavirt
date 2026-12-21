package executor

import (
	"context"
	"math"

	"github.com/glebvmx/clavirt/internal/store"
)

// Server capability. It neither defines/powers a domain nor releases its fence.
type ColdRestoreTransferLease interface {
	CheckTarget(context.Context, store.RestoreArtifactReceipt, store.RestoreTargetReceipt, int64, func() error) error
	UploadTargetFile(context.Context, store.RestoreTargetReceipt, store.RestoreTargetFile, func() error) error
	VerifyTargetFile(context.Context, store.RestoreTargetReceipt, store.RestoreTargetFile, func() error) error
}

func (e *Executor) copyRestoreTarget(ctx context.Context, id string, b store.RestoreBinding, a store.RestoreArtifactReceipt, r store.RestoreTargetReceipt, lease ColdRestoreArtifactLease, g func() error) error {
	transport, ok := lease.(ColdRestoreTransferLease)
	if !ok {
		return migrationOwnershipError("restore target transfer unavailable")
	}
	var needed int64
	for _, f := range r.Files {
		p, err := e.Store.RestoreUpload(id, f.WorkPath)
		if err != nil {
			return err
		}
		if !p.Started {
			if f.Bytes > math.MaxInt64-needed {
				return migrationOwnershipError("restore copy capacity overflow")
			}
			needed += f.Bytes
		}
	}
	if err := transport.CheckTarget(ctx, a, r, needed, g); err != nil {
		return err
	}
	for _, f := range r.Files {
		if err := g(); err != nil {
			return err
		}
		p, err := e.Store.RestoreUpload(id, f.WorkPath)
		if err != nil {
			return err
		}
		if p.Started {
			// Includes a complete upload whose reply/verified journal commit was lost.
			// Missing/partial/mismatched bytes refuse; never reopen that name for write.
			if err = transport.VerifyTargetFile(ctx, r, f, g); err != nil {
				return err
			}
		} else {
			fresh, err := e.Store.BeginRestoreUpload(id, b, f.WorkPath)
			if err != nil {
				return err
			}
			if !fresh {
				return migrationOwnershipError("restore upload already attempted")
			}
			if err = g(); err != nil {
				return err
			}
			if err = transport.UploadTargetFile(ctx, r, f, g); err != nil {
				return err
			}
		}
		if err = g(); err != nil {
			return err
		}
		if err = e.Store.RecordRestoreUploadVerified(id, b, f.WorkPath); err != nil {
			return err
		}
	}
	// Readiness is an observation, never durable permission to define/start.
	if err := transport.CheckTarget(ctx, a, r, 0, g); err != nil {
		return err
	}
	for _, f := range r.Files {
		if err := g(); err != nil {
			return err
		}
		if err := transport.VerifyTargetFile(ctx, r, f, g); err != nil {
			return err
		}
	}
	if err := g(); err != nil {
		return err
	}
	return e.Store.RecordRestoreCopyVerified(id, b)
}
