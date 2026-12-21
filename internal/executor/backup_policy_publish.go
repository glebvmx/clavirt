package executor

import (
	"context"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

// Trusted server-owned write capability, distinct from read-only outcome IO.
// Publish creates the exact consistent checkpoint and sends it to the pinned
// independent target. It returns a separate reader bound to that actual source
// checkpoint; neither a caller proof nor transport success can be adopted.
type BackupPolicyPublisher interface {
	SourceIdentity(context.Context, domain.VmRecord) (ColdMigrateNodeIdentity, error)
	Publish(context.Context, store.BackupPolicyCheckpointIntent, string, func() error) (BackupPolicyOutcomeProvider, error)
}

// PublishCheckpoint preserves the original lease/budget and records only fresh
// verified proof. No public runtime, schedule, completion or retry is enabled.
func (l *BackupPolicyMetadataLease) PublishCheckpoint() (out BackupPolicyOutcomeResult, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err = l.checkLocked(); err != nil {
		return
	}
	_, slot, err := l.e.Store.BackupPolicySlot(l.id)
	if err != nil {
		return
	}
	if _, ok := l.e.AllowPolicyPublishUUID[slot.VMUUID]; !ok {
		return out, denyHostMutateErr()
	}
	if _, ok := l.e.AllowPolicyOutcomeUUID[slot.VMUUID]; !ok {
		return out, denyHostMutateErr()
	}
	if l.publishedOutcome != nil {
		return l.verifyPublicationLocked(l.publishedOutcome)
	}
	publisher := l.e.BackupPolicyPublisher
	if l.runtimePublisher != nil {
		publisher = l.runtimePublisher
	}
	if publisher == nil {
		return out, denyHostMutateErr()
	}
	ctx, cancel := context.WithDeadline(l.ctx, l.deadline)
	defer cancel()
	intent, err := l.e.Store.PrepareBackupPolicyCheckpoint(l.id, l.owner, l.e.policyWorkerNow())
	if err != nil {
		return
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := l.checkLocked(); err != nil {
			return err
		}
		if _, ok := l.e.AllowPolicyPublishUUID[slot.VMUUID]; !ok {
			return denyHostMutateErr()
		}
		if _, ok := l.e.AllowPolicyOutcomeUUID[slot.VMUUID]; !ok {
			return denyHostMutateErr()
		}
		if _, err := l.e.Store.PrepareBackupPolicyCheckpoint(l.id, l.owner, l.e.policyWorkerNow()); err != nil {
			return err
		}
		id, err := publisher.SourceIdentity(ctx, intent.Owner)
		if err != nil {
			return err
		}
		if id.ID != slot.SourceNode || id.HostUUID != slot.SourceHost {
			return migrationOwnershipError("publisher physical source differs")
		}
		return ctx.Err()
	}
	if err = check(); err != nil {
		return
	}
	if err = l.e.Store.BeginBackupPolicySourcePublication(l.id, l.owner, l.e.policyWorkerNow()); err != nil {
		return
	}
	defer func() {
		if err != nil {
			_, blockErr := l.e.Store.BlockBackupPolicySlot(l.id)
			err = errors.Join(err, blockErr)
		}
	}()
	reader, err := publisher.Publish(ctx, intent, l.e.Store.Path(), check)
	if err != nil {
		return out, err
	}
	if reader == nil {
		return out, migrationOwnershipError("published checkpoint has no trusted reader")
	}
	if err = check(); err != nil {
		return
	}
	l.publishedOutcome = reader
	return l.verifyPublicationLocked(reader)
}
