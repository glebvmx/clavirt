package executor

import (
	"context"
	"errors"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

type BackupPolicyRecoveryResult struct {
	Operation      domain.Operation
	Reused         bool
	SourceRestored bool
}

func (e *Executor) policyRuntimeForSlot(id string) (*BackupPolicyRuntimeConfig, error) {
	_, slot, err := e.Store.BackupPolicySlot(id)
	if err != nil {
		return nil, err
	}
	c := e.BackupPolicyRuntime
	if e.BackupPolicySchedule != nil {
		if c != nil || e.BackupPolicySchedule.Validate() != nil {
			return nil, migrationOwnershipError("invalid exclusive recovery schedule")
		}
		c, err = e.BackupPolicySchedule.forSlot(slot)
		if err != nil {
			return nil, err
		}
	}
	if c == nil || c.Slot != slot {
		return nil, migrationOwnershipError("configured original policy slot required")
	}
	return e.policyRuntimeGrant(c)
}

// RecoverBackupPolicy restores only the original source. It never captures a
// fresh point, restarts the parent worker, publishes or marks protection healthy.
// An unknown capture without prepared receipt stays fenced for explicit abort.
func (e *Executor) RecoverBackupPolicy(ctx context.Context, id string) (out BackupPolicyRecoveryResult, err error) {
	if e.BackupPolicyRuntime == nil && e.BackupPolicySchedule == nil {
		return out, denyHostMutateErr()
	}
	c, err := e.policyRuntimeForSlot(id)
	if err != nil {
		return
	}
	if c.ManagedBoot == nil || c.ManagedBoot.Restore == nil {
		return out, denyHostMutateErr()
	}
	// A separate bounded restoration request, never renewal of capture authority.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.Slot.BudgetSeconds)*time.Second)
	defer cancel()
	uuid := c.Slot.VMUUID
	boot := c.ManagedBoot
	pinnedSlot, pinnedSource := c.Slot, c.Source
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.authorizePolicyBoot(uuid); err != nil {
			return err
		}
		for _, g := range []map[string]struct{}{e.AllowPolicyRecoveryUUID, e.AllowHostMutateUUID, e.AllowPolicyMetadataResolveUUID} {
			if _, ok := g[uuid]; !ok {
				return denyHostMutateErr()
			}
		}
		current, err := e.policyRuntimeForSlot(id)
		if err != nil {
			return err
		}
		if current != c || c.Slot != pinnedSlot || c.Source != pinnedSource || c.ManagedBoot != boot || boot.Off == nil || boot.On == nil || boot.Restore == nil || c.Validate() != nil {
			return migrationOwnershipError("original recovery configuration changed")
		}
		return nil
	}
	if err = check(); err != nil {
		return
	}
	parent, _, err := e.Store.BackupPolicySlot(id)
	if err != nil {
		return
	}
	if parent.Status == domain.OpResolved && parent.Stage == store.BackupPolicyMetadataResolved {
		_, err = e.Store.ResolveBackupPolicyMetadata(id, e.policyWorkerNow())
		return BackupPolicyRecoveryResult{Operation: parent, Reused: true, SourceRestored: true}, err
	}
	e.liveMu.Lock()
	if _, busy := e.liveOps[id]; busy {
		e.liveMu.Unlock()
		return out, migrationOwnershipError("original policy process still live")
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[id] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(id)
	off, on, restore := c.ManagedBoot.Off.Binding(), c.ManagedBoot.On.Binding(), c.ManagedBoot.Restore.Binding()
	guard := func() error {
		if err := check(); err != nil {
			return err
		}
		if !e.isLive(id) || c.ManagedBoot.Off.Binding() != off || c.ManagedBoot.On.Binding() != on || c.ManagedBoot.Restore.Binding() != restore {
			return migrationOwnershipError("original recovery provider/process changed")
		}
		parent, _, err := e.Store.BackupPolicySlot(id)
		if err != nil {
			return err
		}
		if parent.Status != domain.OpBlocked || parent.Stage != store.BackupPolicySlotUnknown {
			return migrationOwnershipError("original recovery parent changed")
		}
		return nil
	}
	// Every iteration advances a distinct proven original phase. No IO failure
	// is retried here, and no branch can call Collect for a missing receipt.
	for step := 0; step < 8; step++ {
		if err = guard(); err != nil {
			return
		}
		plan, getErr := e.Store.BackupPolicyManagedRecoveryPlan(id)
		if getErr != nil {
			return out, getErr
		}
		if plan.Child.OperationID != "" && e.isLive(plan.Child.OperationID) {
			return out, migrationOwnershipError("original child process still live")
		}
		switch plan.Action {
		case "resolve":
			identity, probeErr := c.ObserveSource(ctx, plan.VM)
			if probeErr != nil {
				return out, probeErr
			}
			if identity != c.Source {
				return out, migrationOwnershipError("restored physical source differs")
			}
			if err = guard(); err != nil {
				return
			}
			if _, err = e.Store.ResolveBackupPolicyMetadata(id, e.policyWorkerNow()); err != nil {
				return
			}
			out.Operation, err = e.Store.GetOperation(id)
			out.SourceRestored = err == nil
			return
		case "boot-off", "boot-on", "boot-restore":
			provider := c.ManagedBoot.Off
			token, _ := store.BackupPolicyBootToken(plan.Slot, false)
			if plan.Action == "boot-on" {
				provider = c.ManagedBoot.On
				token, _ = store.BackupPolicyBootToken(plan.Slot, true)
			}
			if plan.Action == "boot-restore" {
				provider = c.ManagedBoot.Restore
				token, _ = store.BackupPolicyRestoreBootToken(plan.Slot)
			}
			b := provider.Binding()
			hooks := &bootPolicyRunHooks{before: guard, claimed: func(child string) error {
				if err := guard(); err != nil {
					return err
				}
				if !e.isLive(child) {
					return migrationOwnershipError("recovery boot child process absent")
				}
				return e.Store.CheckBackupPolicyManagedRecoveryClaim(id, child, plan.Action)
			}}
			_, err = e.configureBootPolicy(ctx, b.VMID, b.ProfileSHA256, token, b.ExpectedVersion, plan.Child.OperationID != "", provider, hooks)
			if err != nil {
				return
			}
		case "stop", "start":
			hooks := &powerRunHooks{before: guard, node: func(actual domain.VmRecord, node PowerNode) error {
				if err := guard(); err != nil {
					return err
				}
				if node.NodeID != plan.Slot.SourceNode || node.HostUUID != plan.Slot.SourceHost || !samePowerVM(actual, plan.VM) {
					return migrationOwnershipError("managed recovery physical power source differs")
				}
				return nil
			}, claimed: func(child string) error {
				if err := guard(); err != nil {
					return err
				}
				if !e.isLive(child) {
					return migrationOwnershipError("recovery power child process absent")
				}
				return e.Store.CheckBackupPolicyManagedRecoveryClaim(id, child, plan.Action)
			}}
			if plan.Child.OperationID != "" {
				if plan.Child.Status != domain.OpBlocked {
					return out, migrationOwnershipError("orphan power child requires reconciliation first")
				}
				_, err = e.resumeBlockedPowerWithHooks(ResolveBlockedSpec{VmID: plan.VM.VmID, OperationID: plan.Child.OperationID, ExpectedVersion: plan.VM.Version}, plan.Child, hooks)
			} else {
				if plan.Action != "start" {
					return out, migrationOwnershipError("recovery cannot create another stop")
				}
				token, _ := store.BackupPolicyPowerToken(plan.Slot, domain.OpStart)
				_, err = e.startWithPolicyHooks(plan.VM.VmID, plan.VM.Version, token, hooks)
			}
			if err != nil {
				return
			}
		case "capture":
			// Never silently perform capture again. Only an existing prepared receipt
			// can use the original cold API's Revalidate/Commit path here.
			if _, err = e.Store.BackupReceipt(plan.Child.OperationID); err != nil {
				return out, migrationOwnershipError("capture unknown without prepared receipt; preserve fence or explicitly abort through cold API")
			}
			if err = e.authorizeColdBackup(uuid); err != nil {
				return
			}
			token, _ := store.BackupPolicyCaptureToken(plan.Slot)
			hooks := &backupRunHooks{check: guard, target: func(target store.BackupTarget) error {
				if target.NodeID != plan.Slot.SourceNode || target.HostUUID != plan.Slot.SourceHost {
					return migrationOwnershipError("recovery capture target differs")
				}
				return guard()
			}, admitted: func(child string) error {
				if child != plan.Child.OperationID {
					return migrationOwnershipError("recovery capture child differs")
				}
				return guard()
			}}
			_, err = e.runColdBackup(ctx, ColdBackupSpec{VMID: plan.VM.VmID, ExpectedVersion: plan.VM.Version, IdempotencyKey: token}, true, hooks)
			if err != nil {
				return
			}
		default:
			return out, migrationOwnershipError("unsupported managed recovery phase")
		}
	}
	return out, errors.New("managed recovery exceeded original phase bound")
}
