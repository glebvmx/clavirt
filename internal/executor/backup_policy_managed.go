package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

// Trusted immutable pair for a single slot. Neither provider is selected by
// staff JSON; standalone ConfiguredBootPolicy and the legacy schema2 stay intact.
type BackupPolicyManagedBoot struct {
	Off     ConfiguredBootPolicy
	On      ConfiguredBootPolicy
	Restore ConfiguredBootPolicy
}

func bootDigest(b BootPolicyBinding) string {
	b.ProfileSHA256 = ""
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func (c *BackupPolicyManagedBoot) validate(slot store.BackupPolicySlotIntent) error {
	if c == nil || c.Off == nil || c.On == nil {
		return denyHostMutateErr()
	}
	if err := ValidateBackupPolicyManagedBindings(slot, c.Off.Binding(), c.On.Binding()); err != nil {
		return err
	}
	if c.Restore != nil {
		b := c.Off.Binding()
		b.ExpectedVersion++
		b.BeforeAutostart = false
		b.Autostart = true
		b.ProfileSHA256 = bootDigest(b)
		if c.Restore.Binding() != b {
			return migrationOwnershipError("managed restore profile differs")
		}
	}
	return nil
}

func ValidateBackupPolicyManagedBindings(slot store.BackupPolicySlotIntent, off, on BootPolicyBinding) error {
	if off.Name == "" || len(off.Name) > 128 || off.VMID != slot.VMID || off.UUID != slot.VMUUID || off.NodeID != slot.SourceNode || off.HostUUID != slot.SourceHost || off.ExpectedVersion != slot.ExpectedVersion || off.State != domain.VmActive || !off.BeforeAutostart || off.Autostart || !importHash.MatchString(off.BeforeXMLSHA256) || off.ProfileSHA256 != bootDigest(off) {
		return migrationOwnershipError("managed OFF profile differs")
	}
	expected := off
	expected.ExpectedVersion += 3
	expected.BeforeAutostart = false
	expected.Autostart = true
	expected.ProfileSHA256 = bootDigest(expected)
	if on != expected {
		return migrationOwnershipError("managed ON profile differs")
	}
	return nil
}

// CaptureManaged runs one existing owned OFF/stop/capture/start/ON lineage. It
// never retries unknown work. Publication and final protection remain separate.
func (l *BackupPolicyMetadataLease) CaptureManaged(c *BackupPolicyManagedBoot) (result ColdBackupResult, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.managedBoot {
		return result, denyHostMutateErr()
	}
	if err = l.checkLocked(); err != nil {
		return
	}
	_, slot, err := l.e.Store.BackupPolicySlot(l.id)
	if err != nil {
		return
	}
	if err = c.validate(slot); err != nil {
		return
	}
	off, on := c.Off.Binding(), c.On.Binding()
	prior := l.runtimeCheck
	l.runtimeCheck = func() error {
		if prior != nil {
			if err := prior(); err != nil {
				return err
			}
		}
		if c.Off == nil || c.On == nil || c.Off.Binding() != off || c.On.Binding() != on {
			return migrationOwnershipError("managed boot profiles changed")
		}
		if err := l.e.authorizePolicyBoot(slot.VMUUID); err != nil {
			return err
		}
		for _, g := range []map[string]struct{}{l.e.AllowHostMutateUUID, l.e.AllowPolicyCaptureUUID} {
			if _, ok := g[slot.VMUUID]; !ok {
				return denyHostMutateErr()
			}
		}
		if l.e.ColdBackupCollector == nil {
			return denyHostMutateErr()
		}
		return l.e.authorizeColdBackup(slot.VMUUID)
	}
	defer func() { l.runtimeCheck = prior }()
	if err = l.checkLocked(); err != nil {
		return
	}
	vm, replay, err := l.e.Store.BackupPolicyActiveInput(l.id, l.owner, l.e.policyWorkerNow())
	if err != nil {
		return
	}
	if replay != nil {
		result.Operation, err = l.e.Store.GetOperation(replay.CaptureID)
		if err == nil {
			result.Receipt = &replay.Receipt
		}
		return
	}
	// A partial phase cannot silently become a continuation after restart.
	parent, _, err := l.e.Store.BackupPolicySlot(l.id)
	if err != nil {
		return
	}
	if parent.Stage != store.BackupPolicyWorkerClaimed || vm.Version != slot.ExpectedVersion {
		return result, migrationOwnershipError("managed cycle requires original fresh phase")
	}
	target, err := l.e.ColdBackupCollector.Target(l.ctx)
	if err != nil {
		return result, err
	}
	if target.Validate() != nil || target.NodeID != slot.SourceNode || target.HostUUID != slot.SourceHost {
		return result, migrationOwnershipError("managed capture requires local source archive")
	}
	cold := vm
	cold.State = domain.VmStopped
	if err = (store.BackupBinding{Schema: 1, HostUUID: slot.SourceHost, SourceVM: cold}).Validate(); err != nil {
		return
	}
	defer func() {
		if err != nil {
			_, blockErr := l.e.Store.BlockBackupPolicySlot(l.id)
			err = errors.Join(err, blockErr)
		}
	}()
	if _, err = l.runBootPolicyLocked(c.Off, false); err != nil {
		return
	}
	result, err = l.captureActiveLocked()
	if err != nil {
		return
	}
	if _, err = l.runBootPolicyLocked(c.On, true); err != nil {
		return
	}
	return result, l.checkLocked()
}
