package executor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// BackupPolicyMetadataLease grants guarded journal linkage. Read-only outcome
// IO and owned capture/power require separate server grants/providers. The
// metadata lease alone never grants VM IO; public/default execution is closed.
type BackupPolicyMetadataLease struct {
	mu               sync.Mutex
	e                *Executor
	ctx              context.Context
	id               string
	owner            string
	closed           bool
	deadline         time.Time
	publishedOutcome BackupPolicyOutcomeProvider
	runtimeCheck     func() error
	runtimePublisher BackupPolicyPublisher
	managedBoot      bool
}

func (e *Executor) policyWorkerNow() time.Time { return time.Unix(0, int64(e.Clock()*1e9)).UTC() }

func (e *Executor) ClaimBackupPolicyMetadata(ctx context.Context, id string) (*BackupPolicyMetadataLease, error) {
	return e.claimBackupPolicyMetadata(ctx, id, "")
}

func (e *Executor) claimBackupPolicyMetadata(ctx context.Context, id, bootXML string) (*BackupPolicyMetadataLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	owner := hex.EncodeToString(nonce[:])
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	if _, ok := e.liveOps[id]; ok {
		return nil, &policy.Error{Code: domain.CodeConflict, Message: "slot process owner still live"}
	}
	claimedAt := e.policyWorkerNow()
	var slot store.BackupPolicySlotIntent
	var err error
	if bootXML == "" {
		_, slot, err = e.Store.ClaimBackupPolicyWorker(id, owner, claimedAt)
	} else {
		_, slot, err = e.Store.ClaimBackupPolicyWorkerWithBoot(id, owner, bootXML, claimedAt)
	}
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		_, blockErr := e.Store.BlockBackupPolicySlot(id)
		return nil, errors.Join(err, blockErr)
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[id] = struct{}{}
	deadline := claimedAt.Add(time.Duration(slot.BudgetSeconds) * time.Second)
	start, _ := time.Parse(time.RFC3339Nano, slot.SlotStart)
	windowEnd := start.Add(time.Duration(slot.CadenceSeconds+slot.BudgetSeconds) * time.Second)
	if windowEnd.Before(deadline) {
		deadline = windowEnd
	}
	return &BackupPolicyMetadataLease{e: e, ctx: ctx, id: id, owner: owner, deadline: deadline, managedBoot: bootXML != ""}, nil
}

func (l *BackupPolicyMetadataLease) checkLocked() error {
	if l.runtimeCheck != nil {
		if err := l.runtimeCheck(); err != nil {
			return err
		}
	}
	if l.closed || !l.e.isLive(l.id) {
		return &policy.Error{Code: domain.CodeConflict, Message: "slot process metadata lease absent"}
	}
	if err := l.ctx.Err(); err != nil {
		return err
	}
	return l.e.Store.CheckBackupPolicyMetadataLease(l.id, l.owner, l.e.policyWorkerNow())
}
func (l *BackupPolicyMetadataLease) CheckMetadata() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.checkLocked()
}
func (l *BackupPolicyMetadataLease) AttachCapture(child string) (store.BackupPolicyCaptureLink, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkLocked(); err != nil {
		return store.BackupPolicyCaptureLink{}, err
	}
	return l.e.Store.AttachBackupPolicyCapture(l.id, l.owner, child, l.e.policyWorkerNow())
}
func (l *BackupPolicyMetadataLease) RecordCapture() (store.BackupReceipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkLocked(); err != nil {
		return store.BackupReceipt{}, err
	}
	return l.e.Store.RecordBackupPolicyCapture(l.id, l.owner, l.e.policyWorkerNow())
}
func (l *BackupPolicyMetadataLease) RecordPower(child string, phase domain.OpType) (store.BackupPolicyPowerLink, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkLocked(); err != nil {
		return store.BackupPolicyPowerLink{}, err
	}
	return l.e.Store.RecordBackupPolicyPower(l.id, l.owner, child, phase, l.e.policyWorkerNow())
}
func (l *BackupPolicyMetadataLease) PrepareCheckpoint() (store.BackupPolicyCheckpointIntent, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.checkLocked(); err != nil {
		return store.BackupPolicyCheckpointIntent{}, err
	}
	return l.e.Store.PrepareBackupPolicyCheckpoint(l.id, l.owner, l.e.policyWorkerNow())
}
func (l *BackupPolicyMetadataLease) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	_, err := l.e.Store.BlockBackupPolicySlot(l.id)
	l.e.endLive(l.id)
	return err
}
