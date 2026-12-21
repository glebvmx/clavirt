//go:build libvirt

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

// Admission-only profile omits target/publish and OperationID. After HTTP
// admission, operator config pins its ACTUAL journal ID and fixed receiver.
// A different config cannot claim/restart an already attempted durable slot.
type policyRuntimeFile struct {
	Schema      int                                            `json:"schema"`
	Slot        store.BackupPolicySlotIntent                   `json:"slot"`
	OperationID string                                         `json:"operation_id"`
	Deadline    time.Time                                      `json:"deadline"`
	Target      *libvirtbackend.BackupPolicyVerificationTarget `json:"target,omitempty"`
	Publish     *libvirtbackend.BackupPolicyPublishConfig      `json:"publish,omitempty"`
	Windows     []policyRuntimeFile                            `json:"windows,omitempty"`
	BootOff     *libvirtbackend.BootPolicyProfile              `json:"boot_off,omitempty"`
	BootOn      *libvirtbackend.BootPolicyProfile              `json:"boot_on,omitempty"`
	Recurring   *policyRuntimeFile                             `json:"recurring,omitempty"`
}

func loadBackupPolicyRuntimeFile(path string) (*policyRuntimeFile, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Nlink != 1 || !st.Mode().IsRegular() || st.Size() > 64<<10 || st.Mode().Perm()&0077 != 0 || (owner.Uid != 0 && int(owner.Uid) != os.Geteuid()) {
		return nil, fmt.Errorf("policy config must be private trusted regular file")
	}
	var v policyRuntimeFile
	d := json.NewDecoder(io.LimitReader(f, (64<<10)+1))
	d.DisallowUnknownFields()
	if err = d.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("trailing policy config")
	}
	return &v, nil
}

func prepareBackupPolicyRuntime(v *policyRuntimeFile, grant string, source *libvirtbackend.LocalBackupSource, journal, archiveRoot string, deny bool, worker libvirtbackend.ColdMigrationWorkerConfig) (*executor.BackupPolicyRuntimeConfig, executor.BackupPolicyPublisher, error) {
	if v == nil && grant == "" {
		return nil, nil, nil
	}
	uuid, err := executor.ParseAllowHostMutateUUID(grant)
	if err != nil || uuid != grant || source == nil || !deny || v == nil {
		return nil, nil, fmt.Errorf("policy requires explicit UUID/config and local deny-host-mutate backup")
	}
	c := &executor.BackupPolicyRuntimeConfig{Slot: v.Slot, Source: source.ColdMigrateNodeIdentity, OperationID: v.OperationID, Deadline: v.Deadline}
	c.ObserveSource = func(ctx context.Context, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
		return worker.ObservePolicySource(ctx, *source, vm)
	}
	if v.Recurring != nil || v.BootOff != nil || v.BootOn != nil || v.Schema != 1 || len(v.Windows) != 0 || uuid != v.Slot.VMUUID || c.Validate() != nil {
		return nil, nil, fmt.Errorf("policy source/config differs")
	}
	var publisher executor.BackupPolicyPublisher
	if v.Target == nil && v.Publish == nil {
		if v.OperationID != "" {
			return nil, nil, fmt.Errorf("run profile lacks receiver/publisher")
		}
	} else {
		if v.Target == nil || v.Publish == nil || v.Target.SlotOperationID != v.OperationID || v.Publish.Journal != journal || v.Publish.ArchiveRoot != archiveRoot {
			return nil, nil, fmt.Errorf("actual primary/archive and admitted job required")
		}
		key, _ := v.Slot.Key()
		t := v.Target
		if t.SlotKey != key || t.PolicyHash != v.Slot.PolicyHash || t.SourceNode != v.Slot.SourceNode || t.SourceHost != v.Slot.SourceHost || t.TargetHost != v.Slot.TargetHost || t.VMID != v.Slot.VMID || t.VMUUID != uuid {
			return nil, nil, fmt.Errorf("fixed receiver differs from original slot")
		}
		if v.OperationID == "" {
			c.PublisherForSlot, err = libvirtbackend.NewLocalBackupPolicyPublisherTemplate(*source, *t, worker, *v.Publish)
		} else {
			publisher, err = libvirtbackend.NewLocalBackupPolicyPublisher(*source, *t, worker, *v.Publish)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return c, publisher, nil
}

func prepareBackupPolicyProfile(v *policyRuntimeFile, grant string, source *libvirtbackend.LocalBackupSource, journal, archiveRoot string, deny bool, worker libvirtbackend.ColdMigrationWorkerConfig) (*executor.BackupPolicyRuntimeConfig, *executor.BackupPolicyScheduleConfig, executor.BackupPolicyPublisher, error) {
	if v == nil || v.Schema != 2 {
		c, p, err := prepareBackupPolicyRuntime(v, grant, source, journal, archiveRoot, deny, worker)
		return c, nil, p, err
	}
	if len(v.Windows) < 2 || len(v.Windows) > 16 || v.Slot != (store.BackupPolicySlotIntent{}) || v.OperationID != "" || !v.Deadline.IsZero() || v.Target != nil || v.Publish != nil || v.BootOff != nil || v.BootOn != nil || v.Recurring != nil {
		return nil, nil, nil, fmt.Errorf("schedule requires only 2..16 explicit window profiles")
	}
	s := &executor.BackupPolicyScheduleConfig{}
	for i := range v.Windows {
		c, p, err := prepareBackupPolicyRuntime(&v.Windows[i], grant, source, journal, archiveRoot, deny, worker)
		if err != nil || p != nil || c == nil || c.OperationID != "" || c.PublisherForSlot == nil {
			return nil, nil, nil, fmt.Errorf("window requires an exact fixed receiver/publisher template")
		}
		s.Windows = append(s.Windows, c)
	}
	if err := s.Validate(); err != nil {
		return nil, nil, nil, err
	}
	return nil, s, nil, nil
}

// Imported policy is an explicit schema3 profile, not a broadened local pool.
// Boot profiles are validated before opening DB/libvirt; native providers are
// attached once after backend startup and before API admission is reachable.
func prepareImportedBackupPolicyRuntime(v *policyRuntimeFile, grant, bootGrant string, source *libvirtbackend.ImportedBackupSource, journal, archiveRoot string, deny bool, worker libvirtbackend.ColdMigrationWorkerConfig) (*executor.BackupPolicyRuntimeConfig, executor.BackupPolicyPublisher, error) {
	if v == nil && grant == "" && bootGrant == "" {
		return nil, nil, nil
	}
	uuid, err := executor.ParseAllowHostMutateUUID(grant)
	if err != nil || uuid != grant || source == nil || source.Validate() != nil || source.UUID != uuid || bootGrant != uuid || !deny || v == nil || v.Schema != 3 || v.Recurring != nil || len(v.Windows) != 0 || v.BootOff == nil || v.BootOn == nil || v.BootOff.Validate() != nil || v.BootOn.Validate() != nil || executor.ValidateBackupPolicyManagedBindings(v.Slot, v.BootOff.BootPolicyBinding, v.BootOn.BootPolicyBinding) != nil {
		return nil, nil, fmt.Errorf("imported policy requires exact schema3 source/boot grants/profiles")
	}
	c := &executor.BackupPolicyRuntimeConfig{Slot: v.Slot, Source: source.ColdMigrateNodeIdentity, OperationID: v.OperationID, Deadline: v.Deadline}
	c.ObserveSource = func(ctx context.Context, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
		return worker.ObserveImportedPolicySource(ctx, *source, vm)
	}
	if c.Validate() != nil {
		return nil, nil, fmt.Errorf("imported policy source/slot differs")
	}
	var publisher executor.BackupPolicyPublisher
	if v.Target == nil && v.Publish == nil {
		if v.OperationID != "" {
			return nil, nil, fmt.Errorf("imported run profile requires publisher")
		}
	} else {
		if v.Target == nil || v.Publish == nil || v.Target.SlotOperationID != v.OperationID || v.Publish.Journal != journal || v.Publish.ArchiveRoot != archiveRoot {
			return nil, nil, fmt.Errorf("imported publisher must use actual journal/archive")
		}
		key, _ := v.Slot.Key()
		t := v.Target
		if t.SlotKey != key || t.PolicyHash != v.Slot.PolicyHash || t.SourceNode != v.Slot.SourceNode || t.SourceHost != v.Slot.SourceHost || t.TargetHost != v.Slot.TargetHost || t.VMID != v.Slot.VMID || t.VMUUID != uuid {
			return nil, nil, fmt.Errorf("imported receiver differs from slot")
		}
		if v.OperationID == "" {
			c.PublisherForSlot, err = libvirtbackend.NewImportedBackupPolicyPublisherTemplate(*source, *t, worker, *v.Publish)
		} else {
			publisher, err = libvirtbackend.NewImportedBackupPolicyPublisher(*source, *t, worker, *v.Publish)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return c, publisher, nil
}

func prepareImportedBackupPolicyProfile(v *policyRuntimeFile, grant, bootGrant string, source *libvirtbackend.ImportedBackupSource, journal, archiveRoot string, deny bool, worker libvirtbackend.ColdMigrationWorkerConfig) (*executor.BackupPolicyRuntimeConfig, *executor.BackupPolicyScheduleConfig, executor.BackupPolicyPublisher, error) {
	if v != nil && v.Schema == 4 {
		if v.Recurring == nil || len(v.Windows) != 0 || v.Slot != (store.BackupPolicySlotIntent{}) || v.OperationID != "" || !v.Deadline.IsZero() || v.Target != nil || v.Publish != nil || v.BootOff != nil || v.BootOn != nil {
			return nil, nil, nil, fmt.Errorf("recurring wrapper requires only fixed schema3 template")
		}
		base, p, err := prepareImportedBackupPolicyRuntime(v.Recurring, grant, bootGrant, source, journal, archiveRoot, deny, worker)
		if err != nil || base == nil || p != nil || base.OperationID != "" || base.PublisherForSlot == nil {
			return nil, nil, nil, fmt.Errorf("recurring template requires fixed receiver/publisher")
		}
		r := &executor.BackupPolicyRecurringConfig{Template: base.Slot, Base: base}
		r.Build = func(slot store.BackupPolicySlotIntent) (*executor.BackupPolicyRuntimeConfig, error) {
			actual := recurringImportedWindow(*v.Recurring, slot)
			c, _, err := prepareImportedBackupPolicyRuntime(&actual, grant, bootGrant, source, journal, archiveRoot, deny, worker)
			return c, err
		}
		schedule := &executor.BackupPolicyScheduleConfig{Recurring: r}
		if err = schedule.Validate(); err != nil {
			return nil, nil, nil, err
		}
		return nil, schedule, nil, nil
	}
	if v == nil || v.Schema != 2 {
		c, p, err := prepareImportedBackupPolicyRuntime(v, grant, bootGrant, source, journal, archiveRoot, deny, worker)
		return c, nil, p, err
	}
	if len(v.Windows) < 2 || len(v.Windows) > 16 || v.Slot != (store.BackupPolicySlotIntent{}) || v.OperationID != "" || !v.Deadline.IsZero() || v.Target != nil || v.Publish != nil || v.BootOff != nil || v.BootOn != nil || v.Recurring != nil {
		return nil, nil, nil, fmt.Errorf("imported schedule requires only explicit windows")
	}
	s := &executor.BackupPolicyScheduleConfig{}
	for i := range v.Windows {
		c, p, err := prepareImportedBackupPolicyRuntime(&v.Windows[i], grant, bootGrant, source, journal, archiveRoot, deny, worker)
		if err != nil || p != nil || c == nil || c.OperationID != "" || c.PublisherForSlot == nil {
			return nil, nil, nil, fmt.Errorf("imported window requires fixed publisher template")
		}
		s.Windows = append(s.Windows, c)
	}
	if err := s.Validate(); err != nil {
		return nil, nil, nil, err
	}
	return nil, s, nil, nil
}

func wireImportedPolicyBoot(v *policyRuntimeFile, c *executor.BackupPolicyRuntimeConfig, s *executor.BackupPolicyScheduleConfig, factory func(libvirtbackend.BootPolicyProfile) (executor.ConfiguredBootPolicy, error)) error {
	if v != nil && v.Schema == 4 {
		if v.Recurring == nil || s == nil || s.Recurring == nil || c != nil {
			return fmt.Errorf("recurring boot scope differs")
		}
		r := s.Recurring
		if err := wireImportedPolicyBoot(v.Recurring, r.Base, nil, factory); err != nil {
			return err
		}
		original := r.Build
		r.Build = func(slot store.BackupPolicySlotIntent) (*executor.BackupPolicyRuntimeConfig, error) {
			actual := recurringImportedWindow(*v.Recurring, slot)
			bound, err := original(slot)
			if err != nil {
				return nil, err
			}
			if err = wireImportedPolicyBoot(&actual, bound, nil, factory); err != nil {
				return nil, err
			}
			return bound, nil
		}
		return s.Validate()
	}
	if v == nil || factory == nil {
		return fmt.Errorf("native policy boot factory required")
	}
	if v.Schema == 2 {
		if s == nil || c != nil || len(s.Windows) != len(v.Windows) {
			return fmt.Errorf("imported policy windows differ")
		}
		for i := range v.Windows {
			if err := wireImportedPolicyBoot(&v.Windows[i], s.Windows[i], nil, factory); err != nil {
				return err
			}
		}
		return s.Validate()
	}
	if v.Schema != 3 || c == nil || s != nil || v.BootOff == nil || v.BootOn == nil {
		return fmt.Errorf("imported boot profile mismatch")
	}
	off, err := factory(*v.BootOff)
	if err != nil {
		return err
	}
	on, err := factory(*v.BootOn)
	if err != nil {
		return err
	}
	restoreProfile := *v.BootOff
	restoreProfile.ExpectedVersion++
	restoreProfile.BeforeAutostart = false
	restoreProfile.Autostart = true
	restoreProfile.ProfileSHA256 = restoreProfile.Digest()
	restore, err := factory(restoreProfile)
	if err != nil {
		return err
	}
	c.ManagedBoot = &executor.BackupPolicyManagedBoot{Off: off, On: on, Restore: restore}
	return c.Validate()
}

// Derive only server clock/OCC fields. Source/name/XML/receiver/PKI remain pinned.
func recurringImportedWindow(template policyRuntimeFile, slot store.BackupPolicySlotIntent) policyRuntimeFile {
	v := template
	v.Slot = slot
	start, _ := time.Parse(time.RFC3339Nano, slot.SlotStart)
	v.Deadline = start.Add(time.Duration(slot.BudgetSeconds) * time.Second)
	off, on, target := *template.BootOff, *template.BootOn, *template.Target
	off.ExpectedVersion = slot.ExpectedVersion
	off.ProfileSHA256 = off.Digest()
	on.ExpectedVersion = slot.ExpectedVersion + 3
	on.ProfileSHA256 = on.Digest()
	target.SlotKey, _ = slot.Key()
	v.BootOff, v.BootOn, v.Target = &off, &on, &target
	return v
}
