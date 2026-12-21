//go:build clavirt_break_glass

package domain

import "time"

// RetirementWindowOpen permits a caller to use an approved emergency window.
func RetirementWindowOpen(until time.Time) bool {
	return !until.IsZero() && time.Now().Before(until)
}
