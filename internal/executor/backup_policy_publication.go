package executor

import (
	"context"
	"database/sql"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

// Trusted server-injected READ-ONLY verifier, never staff JSON/paths/endpoints.
// No implementation is wired in native/runtime. Open/Verify must be bounded,
// honor context/check, freshly verify CP/VM bytes/journal binding and actual
// pinned independent target identity. It may not capture/publish or mutate VMs.
type BackupPolicyOutcomeProvider interface {
	// Fresh physical source plus full VM identity/state/resources check; no
	// cache, isolated snapshot or alternate authority may stand in for it.
	SourceIdentity(context.Context, domain.VmRecord) (ColdMigrateNodeIdentity, error)
	Open(context.Context, store.BackupPolicyCheckpointIntent, func() error) (BackupPolicyOutcomeLease, error)
}
type BackupPolicyOutcomeLease interface {
	Verify(context.Context, func() error) (store.BackupPolicyPublicationProof, error)
	Close() error
}
type BackupPolicyOutcomeResult struct {
	Proof            store.BackupPolicyPublicationProof `json:"proof"`
	Reused           bool                               `json:"reused"`
	BytesReverified  bool                               `json:"bytes_reverified"`
	PolicyCompleted  bool                               `json:"policy_completed"`
	ExecutionGranted bool                               `json:"execution_granted"`
}

func (l *BackupPolicyMetadataLease) authorizeOutcome(uuid string, provider BackupPolicyOutcomeProvider) error {
	parsed, err := ParseAllowHostMutateUUID(uuid)
	if err != nil || parsed != uuid {
		return denyHostMutateErr()
	}
	if _, ok := l.e.AllowPolicyOutcomeUUID[uuid]; !ok {
		return denyHostMutateErr()
	}
	if provider == nil {
		return denyHostMutateErr()
	}
	return nil
}

// VerifyPublication is private read-only proof adoption under an additional
// explicit grant/provider. It never grants VM IO or completes the policy.
func (l *BackupPolicyMetadataLease) VerifyPublication() (out BackupPolicyOutcomeResult, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.verifyPublicationLocked(l.e.BackupPolicyOutcomes)
}

// Caller holds the metadata lease; provider is trusted server configuration,
// including a job-bound reader created after successful source publication.
func (l *BackupPolicyMetadataLease) verifyPublicationLocked(provider BackupPolicyOutcomeProvider) (out BackupPolicyOutcomeResult, err error) {
	if err = l.checkLocked(); err != nil {
		return out, err
	}
	_, slot, err := l.e.Store.BackupPolicySlot(l.id)
	if err != nil {
		return out, err
	}
	if err = l.authorizeOutcome(slot.VMUUID, provider); err != nil {
		return out, err
	}
	verifyCtx, cancel := context.WithDeadline(l.ctx, l.deadline)
	defer cancel()
	intent, err := l.e.Store.PrepareBackupPolicyCheckpoint(l.id, l.owner, l.e.policyWorkerNow())
	if err != nil {
		return out, err
	}
	guard := func() error {
		if err := verifyCtx.Err(); err != nil {
			return err
		}
		if err := l.checkLocked(); err != nil {
			return err
		}
		if err := l.authorizeOutcome(slot.VMUUID, provider); err != nil {
			return err
		}
		if _, err := l.e.Store.PrepareBackupPolicyCheckpoint(l.id, l.owner, l.e.policyWorkerNow()); err != nil {
			return err
		}
		id, err := provider.SourceIdentity(verifyCtx, intent.Owner)
		if err != nil {
			return err
		}
		if id.ID != slot.SourceNode || id.HostUUID != slot.SourceHost {
			return migrationOwnershipError("policy verifier source identity differs")
		}
		return verifyCtx.Err()
	}
	if err = guard(); err != nil {
		fail := l.e.Store.FailBackupPolicyVerification(l.id, l.owner, "source_identity", l.e.policyWorkerNow())
		return out, errors.Join(err, fail)
	}
	prior, readErr := l.e.Store.BackupPolicyPublication(l.id)
	if readErr == nil {
		out.Proof, err = l.e.Store.RecordBackupPolicyPublication(l.id, l.owner, prior, l.e.policyWorkerNow())
		out.Reused = true
		return out, err
	}
	if readErr != sql.ErrNoRows {
		return out, readErr
	}
	if err = l.e.Store.BeginBackupPolicyPublicationVerification(l.id, l.owner, l.e.policyWorkerNow()); err != nil {
		return out, err
	}
	reason := "open"
	defer func() {
		if err != nil {
			err = errors.Join(err, l.e.Store.FailBackupPolicyVerification(l.id, l.owner, reason, l.e.policyWorkerNow()))
		}
	}()
	artifact, err := provider.Open(verifyCtx, intent, guard)
	if err != nil {
		if artifact != nil {
			err = errors.Join(err, artifact.Close())
		}
		return out, err
	}
	if artifact == nil {
		return out, migrationOwnershipError("policy verification lease absent")
	}
	reason = "verify"
	proof, verifyErr := artifact.Verify(verifyCtx, guard)
	closeErr := artifact.Close()
	if verifyErr != nil {
		return out, errors.Join(verifyErr, closeErr)
	}
	if closeErr != nil {
		reason = "close"
		return out, closeErr
	}
	reason = "lease_or_source_changed"
	if err = guard(); err != nil {
		return out, err
	}
	reason = "commit"
	out.Proof, err = l.e.Store.RecordBackupPolicyPublication(l.id, l.owner, proof, l.e.policyWorkerNow())
	if err != nil {
		return out, err
	}
	out.BytesReverified = true
	return out, nil
}
