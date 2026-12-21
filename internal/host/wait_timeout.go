package host

import (
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const (
	detailWait        = "wait"
	detailWaitTimeout = "timeout"
)

// ShutoffWaitTimeout is the only WaitShutoff error that may authorize Destroy.
// Observation, identity, and other unknown_state errors must not use this marker.
func ShutoffWaitTimeout(name, uuid, lastState string) *policy.Error {
	return &policy.Error{
		Code:    domain.CodeUnknownState,
		Message: "domain did not reach shutoff",
		Details: map[string]any{
			"name":       name,
			"uuid":       uuid,
			"last_state": lastState,
			detailWait:   detailWaitTimeout,
		},
	}
}

// AllowsDestroyAfterWait is true only for a typed ACPI wait timeout whose
// snapshot still names the expected UUID and a live (running/stopping) state.
func AllowsDestroyAfterWait(err error, expectUUID string, snap Snapshot) bool {
	if err == nil || expectUUID == "" || snap.UUID == "" || snap.UUID != expectUUID {
		return false
	}
	pe, ok := err.(*policy.Error)
	if !ok || pe.Details == nil || pe.Details[detailWait] != detailWaitTimeout {
		return false
	}
	du, _ := pe.Details["uuid"].(string)
	if du != expectUUID {
		return false
	}
	switch snap.State {
	case "running", "stopping":
		return true
	default:
		return false
	}
}
