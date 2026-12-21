package executor

import (
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// Server-owned fixed scope. Template.SlotStart anchors cadence; its version is
// used only to validate the template. Fresh admission uses authoritative OCC.
// Build must be pure: it binds native providers but performs no host effects.
// The durable slot, never current VM/version/clock, drives run and recovery.
type BackupPolicyRecurringConfig struct {
	Template store.BackupPolicySlotIntent
	Base     *BackupPolicyRuntimeConfig
	Build    func(store.BackupPolicySlotIntent) (*BackupPolicyRuntimeConfig, error)
	mu       sync.Mutex
	pinned   *store.BackupPolicySlotIntent
	cache    map[store.BackupPolicySlotIntent]*BackupPolicyRuntimeConfig
}

func (r *BackupPolicyRecurringConfig) validate() error {
	if r == nil || r.Build == nil || r.Base == nil || r.Base.Validate() != nil || r.Base.Slot != r.Template || r.Base.OperationID != "" || r.Base.PublisherForSlot == nil || r.Template.BudgetSeconds >= r.Template.CadenceSeconds {
		return migrationOwnershipError("invalid fixed recurring policy template")
	}
	_, err := r.Template.Key()
	return err
}
func (r *BackupPolicyRecurringConfig) matches(slot store.BackupPolicySlotIntent) bool {
	fixed := slot
	fixed.SlotStart = r.Template.SlotStart
	fixed.ExpectedVersion = r.Template.ExpectedVersion
	start, err := time.Parse(time.RFC3339Nano, slot.SlotStart)
	anchor, _ := time.Parse(time.RFC3339Nano, r.Template.SlotStart)
	return err == nil && fixed == r.Template && !start.Before(anchor) && start.Sub(anchor)%(time.Duration(slot.CadenceSeconds)*time.Second) == 0
}
func (r *BackupPolicyRecurringConfig) forSlot(slot store.BackupPolicySlotIntent) (*BackupPolicyRuntimeConfig, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	if !r.matches(slot) {
		return nil, migrationOwnershipError("original slot outside fixed recurring policy")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pinned == nil {
		pin := r.Template
		r.pinned = &pin
		r.cache = map[store.BackupPolicySlotIntent]*BackupPolicyRuntimeConfig{}
	}
	if *r.pinned != r.Template {
		return nil, migrationOwnershipError("recurring policy scope changed")
	}
	if c := r.cache[slot]; c != nil {
		if c.Validate() != nil || c.Slot != slot {
			return nil, migrationOwnershipError("bound recurring runtime changed")
		}
		return c, nil
	}
	c, err := r.Build(slot)
	start, _ := time.Parse(time.RFC3339Nano, slot.SlotStart)
	if err != nil {
		return nil, err
	}
	if c == nil || c.Validate() != nil || c.Slot != slot || c.Source != r.Base.Source || c.OperationID != "" || c.PublisherForSlot == nil || !c.Deadline.Equal(start.Add(time.Duration(slot.BudgetSeconds)*time.Second)) {
		return nil, migrationOwnershipError("built recurring slot differs")
	}
	r.cache[slot] = c
	return c, nil
}
func (r *BackupPolicyRecurringConfig) admission(s *store.Store, now time.Time) (*BackupPolicyRuntimeConfig, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	anchor, _ := time.Parse(time.RFC3339Nano, r.Template.SlotStart)
	if now.Before(anchor) {
		return nil, migrationOwnershipError("recurring policy has not started")
	}
	cadence := time.Duration(r.Template.CadenceSeconds) * time.Second
	start := anchor.Add(now.Sub(anchor) / cadence * cadence)
	if !now.Before(start.Add(time.Duration(r.Template.BudgetSeconds) * time.Second)) {
		return nil, migrationOwnershipError("no eligible recurring window; no catch-up")
	}
	slot := r.Template
	slot.SlotStart = start.UTC().Format("2006-01-02T15:04:05+00:00")
	key, err := slot.Key()
	if err != nil {
		return nil, err
	}
	// Same window replay must retain its original version after source return.
	prior, err := s.GetOperationByClientToken("backup-policy:" + key)
	if err == nil {
		_, original, e := s.BackupPolicySlot(prior.OperationID)
		if e != nil {
			return nil, e
		}
		return r.forSlot(original)
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return nil, err
	}
	vm, err := s.GetVM(slot.VMID)
	if err != nil {
		return nil, err
	}
	slot.ExpectedVersion = vm.Version
	return r.forSlot(slot)
}
func (s *BackupPolicyScheduleConfig) forSlot(slot store.BackupPolicySlotIntent) (*BackupPolicyRuntimeConfig, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if s.Recurring != nil {
		return s.Recurring.forSlot(slot)
	}
	for _, c := range s.Windows {
		if c.Slot == slot {
			return c, nil
		}
	}
	return nil, migrationOwnershipError("configured original policy window required")
}
