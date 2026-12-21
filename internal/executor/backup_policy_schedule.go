package executor

import (
	"time"

	"github.com/glebvmx/clavirt/internal/store"
)

// Explicit finite windows, not an unbounded policy expander or a timer. Every
// window keeps its own original OCC, deadline and fixed receiver/publisher.
// Existing HTTP admission/run and durable Store overlap/worker guards apply.
type BackupPolicyScheduleConfig struct {
	Windows   []*BackupPolicyRuntimeConfig
	Recurring *BackupPolicyRecurringConfig
}

func (s *BackupPolicyScheduleConfig) Validate() error {
	if s != nil && s.Recurring != nil {
		if len(s.Windows) != 0 {
			return migrationOwnershipError("finite and recurring policy are exclusive")
		}
		return s.Recurring.validate()
	}
	if s == nil || len(s.Windows) < 2 || len(s.Windows) > 16 {
		return migrationOwnershipError("policy schedule needs 2..16 explicit windows")
	}
	var scope store.BackupPolicySlotIntent
	var previous time.Time
	for i, c := range s.Windows {
		if c == nil || c.Validate() != nil || c.OperationID != "" || c.PublisherForSlot == nil {
			return migrationOwnershipError("window needs exact admission/publisher template")
		}
		start, _ := time.Parse(time.RFC3339Nano, c.Slot.SlotStart)
		pin := c.Slot
		pin.SlotStart, pin.ExpectedVersion = "", 0
		if i == 0 {
			scope = pin
		} else if pin != scope || c.Source != s.Windows[0].Source || start.Sub(previous) != time.Duration(scope.CadenceSeconds)*time.Second {
			return migrationOwnershipError("windows must share policy scope and consecutive cadence")
		}
		previous = start
	}
	return nil
}

func (s *BackupPolicyScheduleConfig) admission(now time.Time) (*BackupPolicyRuntimeConfig, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	// Select only the current configured window. No catch-up, deadline renewal,
	// default idle or automatic retry of an expired previous attempt.
	for i := len(s.Windows) - 1; i >= 0; i-- {
		c := s.Windows[i]
		start, _ := time.Parse(time.RFC3339Nano, c.Slot.SlotStart)
		if !now.Before(start) {
			if !now.Before(c.Deadline) {
				break
			}
			return c, nil
		}
	}
	return nil, migrationOwnershipError("no eligible configured policy window")
}
