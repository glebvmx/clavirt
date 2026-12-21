package executor

import (
	"context"
	"errors"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

// Immutable server-owned ONE-job config. Admission mode has no OperationID.
// After real admission the template binds the actual journal ID lease-locally;
// an operator configures only the exact fixed receiver, without an API restart.
// No endpoint accepts paths, peers, policies or proof JSON.
type BackupPolicyRuntimeConfig struct {
	Slot             store.BackupPolicySlotIntent
	Source           ColdMigrateNodeIdentity
	OperationID      string
	Deadline         time.Time
	ObserveSource    func(context.Context, domain.VmRecord) (ColdMigrateNodeIdentity, error)
	PublisherForSlot func(string) (BackupPolicyPublisher, error)
	ManagedBoot      *BackupPolicyManagedBoot
}

func (c *BackupPolicyRuntimeConfig) Validate() error {
	if c == nil {
		return denyHostMutateErr()
	}
	if _, err := c.Slot.Key(); err != nil {
		return err
	}
	if c.ManagedBoot != nil && c.ManagedBoot.validate(c.Slot) != nil {
		return migrationOwnershipError("invalid managed boot profiles")
	}
	start, _ := time.Parse(time.RFC3339Nano, c.Slot.SlotStart)
	if c.Source.ID != c.Slot.SourceNode || c.Source.HostUUID != c.Slot.SourceHost || c.ObserveSource == nil || !c.Deadline.After(start) || c.Deadline.After(start.Add(time.Duration(c.Slot.CadenceSeconds+c.Slot.BudgetSeconds)*time.Second)) {
		return migrationOwnershipError("invalid one-job runtime binding/deadline")
	}
	return nil
}
func (e *Executor) policyRuntimeForAdmission(vmID string) (*BackupPolicyRuntimeConfig, error) {
	c := e.BackupPolicyRuntime
	if e.BackupPolicySchedule != nil {
		if c != nil {
			return nil, migrationOwnershipError("one-job and scheduled runtime are exclusive")
		}
		var err error
		if e.BackupPolicySchedule.Recurring != nil {
			c, err = e.BackupPolicySchedule.Recurring.admission(e.Store, e.policyWorkerNow())
		} else {
			c, err = e.BackupPolicySchedule.admission(e.policyWorkerNow())
		}
		if err != nil {
			return nil, err
		}
	}
	if c != nil && c.Slot.VMID != vmID {
		return nil, migrationOwnershipError("configured VM differs")
	}
	return e.policyRuntimeGrant(c)
}

func (e *Executor) policyRuntimeGrant(c *BackupPolicyRuntimeConfig) (*BackupPolicyRuntimeConfig, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if _, ok := e.AllowPolicyRunUUID[c.Slot.VMUUID]; !ok {
		return nil, denyHostMutateErr()
	}
	return c, nil
}
func (e *Executor) AdmitBackupPolicy(ctx context.Context, vmID string) (domain.Operation, bool, error) {
	c, err := e.policyRuntimeForAdmission(vmID)
	if err != nil {
		return domain.Operation{}, false, err
	}
	if vmID != c.Slot.VMID {
		return domain.Operation{}, false, migrationOwnershipError("configured VM differs")
	}
	if err = ctx.Err(); err != nil {
		return domain.Operation{}, false, err
	}
	// Durable Store replay retains the original intent across OCC changes.
	op, _, reused, err := e.Store.AdmitBackupPolicySlot(c.Slot, c.Source.HostUUID, e.policyWorkerNow())
	return op, reused, err
}

type BackupPolicyRunResult struct {
	Operation domain.Operation
	Reused    bool
}

func (e *Executor) RunBackupPolicy(ctx context.Context, id string) (out BackupPolicyRunResult, err error) {
	c := e.BackupPolicyRuntime
	schedule := e.BackupPolicySchedule
	if schedule != nil {
		if c != nil || schedule.Validate() != nil {
			return out, migrationOwnershipError("invalid exclusive policy schedule")
		}
		_, slot, getErr := e.Store.BackupPolicySlot(id)
		if getErr != nil {
			return out, getErr
		}
		c, err = schedule.forSlot(slot)
		if err != nil {
			return out, err
		}
	}
	c, err = e.policyRuntimeGrant(c)
	if err != nil {
		return out, err
	}
	if id == "" || (c.OperationID != id && !(c.OperationID == "" && c.PublisherForSlot != nil)) {
		return out, migrationOwnershipError("configured admitted slot required")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	op, slot, err := e.Store.BackupPolicySlot(id)
	if err != nil {
		return out, err
	}
	if slot != c.Slot {
		return out, migrationOwnershipError("configured slot intent differs")
	}
	if op.Status == domain.OpSucceeded && op.Stage == store.BackupPolicyCompleted {
		if _, err = e.Store.CompletedBackupPolicy(id); err != nil {
			return out, err
		}
		return BackupPolicyRunResult{op, true}, nil
	}
	if !e.policyWorkerNow().Before(c.Deadline) {
		return out, migrationOwnershipError("original configured job deadline elapsed")
	}
	if schedule != nil {
		start, _ := time.Parse(time.RFC3339Nano, c.Slot.SlotStart)
		if e.policyWorkerNow().Before(start) {
			return out, migrationOwnershipError("scheduled window has not started")
		}
	}
	// All gates checked before claiming the one-shot worker or stopping a VM.
	for _, grant := range []map[string]struct{}{e.AllowPolicyCaptureUUID, e.AllowColdBackupUUID, e.AllowPolicyPublishUUID, e.AllowPolicyOutcomeUUID} {
		if _, ok := grant[slot.VMUUID]; !ok {
			return out, denyHostMutateErr()
		}
	}
	if e.ColdBackupCollector == nil || (e.BackupPolicyPublisher == nil && c.PublisherForSlot == nil) {
		return out, denyHostMutateErr()
	}
	vm, err := e.Store.GetVM(slot.VMID)
	if err != nil {
		return out, err
	}
	if vm.State == domain.VmActive {
		for _, g := range []map[string]struct{}{e.AllowPolicyPowerUUID, e.AllowHostMutateUUID} {
			if _, ok := g[slot.VMUUID]; !ok {
				return out, denyHostMutateErr()
			}
		}
	}
	bootXML := ""
	if c.ManagedBoot != nil {
		if err = e.authorizePolicyBoot(slot.VMUUID); err != nil {
			return out, err
		}
		if vm.State != domain.VmActive {
			return out, migrationOwnershipError("managed boot requires original active source")
		}
		bootXML = c.ManagedBoot.Off.Binding().BeforeXMLSHA256
	}
	ctx, cancel := context.WithDeadline(ctx, c.Deadline)
	defer cancel()
	l, err := e.claimBackupPolicyMetadata(ctx, id, bootXML)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	if c.PublisherForSlot != nil {
		l.runtimePublisher, err = c.PublisherForSlot(id)
		if err != nil {
			return out, err
		}
		if l.runtimePublisher == nil {
			return out, denyHostMutateErr()
		}
	}
	pinned := *c
	var bootOff, bootOn BootPolicyBinding
	if c.ManagedBoot != nil {
		bootOff, bootOn = c.ManagedBoot.Off.Binding(), c.ManagedBoot.On.Binding()
	}
	l.runtimeCheck = func() error {
		current := e.BackupPolicyRuntime
		if schedule != nil {
			if e.BackupPolicySchedule != schedule || current != nil || schedule.Validate() != nil {
				return migrationOwnershipError("policy schedule changed")
			}
			var getErr error
			current, getErr = schedule.forSlot(c.Slot)
			if getErr != nil {
				return getErr
			}
		} else if e.BackupPolicySchedule != nil {
			return migrationOwnershipError("policy runtime scope changed")
		}
		if current != c || current.Slot != pinned.Slot || current.Source != pinned.Source || current.OperationID != pinned.OperationID || !current.Deadline.Equal(pinned.Deadline) {
			return migrationOwnershipError("one-job runtime changed")
		}
		if current.ManagedBoot != pinned.ManagedBoot {
			return migrationOwnershipError("managed boot mode changed")
		}
		if current.ManagedBoot != nil {
			if current.ManagedBoot.Off == nil || current.ManagedBoot.On == nil || current.ManagedBoot.Off.Binding() != bootOff || current.ManagedBoot.On.Binding() != bootOn {
				return migrationOwnershipError("managed boot providers changed")
			}
			if err := e.authorizePolicyBoot(slot.VMUUID); err != nil {
				return err
			}
		}
		if _, ok := e.AllowPolicyRunUUID[slot.VMUUID]; !ok {
			return denyHostMutateErr()
		}
		return ctx.Err()
	}
	identity, err := c.ObserveSource(ctx, vm)
	if err != nil {
		return out, err
	}
	if identity != c.Source {
		return out, migrationOwnershipError("runtime physical source differs")
	}
	if err = l.CheckMetadata(); err != nil {
		return out, err
	}
	if c.ManagedBoot != nil {
		_, err = l.CaptureManaged(c.ManagedBoot)
	} else if vm.State == domain.VmActive {
		_, err = l.CaptureActive()
	} else {
		_, err = l.CaptureStopped()
	}
	if err != nil {
		return out, err
	}
	fresh, err := l.PublishCheckpoint()
	if err != nil {
		return out, err
	}
	if !fresh.BytesReverified || fresh.Reused {
		return out, migrationOwnershipError("new runtime attempt needs fresh bytes")
	}
	// Protect final source check+commit by the same original metadata owner.
	l.mu.Lock()
	defer l.mu.Unlock()
	if err = l.checkLocked(); err != nil {
		return out, err
	}
	if _, ok := e.AllowPolicyRunUUID[slot.VMUUID]; !ok {
		return out, denyHostMutateErr()
	}
	for _, g := range []map[string]struct{}{e.AllowPolicyPublishUUID, e.AllowPolicyOutcomeUUID} {
		if _, ok := g[slot.VMUUID]; !ok {
			return out, denyHostMutateErr()
		}
	}
	identity, err = l.publishedOutcome.SourceIdentity(ctx, fresh.Proof.Intent.Owner)
	if err != nil {
		return out, err
	}
	if identity != c.Source {
		return out, migrationOwnershipError("completion physical source differs")
	}
	if err = l.checkLocked(); err != nil {
		return out, err
	}
	for _, g := range []map[string]struct{}{e.AllowPolicyPublishUUID, e.AllowPolicyOutcomeUUID} {
		if _, ok := g[slot.VMUUID]; !ok {
			return out, denyHostMutateErr()
		}
	}
	out.Operation, err = e.Store.CompleteBackupPolicy(id, l.owner, e.policyWorkerNow())
	return out, err
}
