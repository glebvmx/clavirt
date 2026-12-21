package qual

import (
	"fmt"
	"os"
	"path/filepath"
)

// WritePassNote records a successful offline/live harness completion marker.
// Callers must treat a non-nil error as FAIL/ABORT — never claim PASS evidence on write failure.
// G4_QUAL_FAULT_EVIDENCE=pass injects a write failure (CI/root-safe fault test).
func WritePassNote(dir, runID string) error {
	if os.Getenv("G4_QUAL_FAULT_EVIDENCE") == "pass" {
		return fmt.Errorf("injected evidence pass fault")
	}
	if dir == "" {
		return fmt.Errorf("diagnostics_dir required for PASS note")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, "PASS.txt")
	return os.WriteFile(path, []byte("status=PASS\nrun_id="+runID+"\n"), 0o644)
}

// RequirePreserve writes PRESERVE.txt and returns a check-style error if evidence cannot be stored.
// On failure the caller must set Status=ABORT (or FAIL) and must not claim preservation succeeded.
func RequirePreserve(dir, runID, status string, notes []string) error {
	if err := PreserveDiagnostics(dir, runID, status, notes); err != nil {
		return fmt.Errorf("evidence preserve failed: %w", err)
	}
	return nil
}
