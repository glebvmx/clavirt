package qual

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
)

// DomainRef is a named domain bound to an owned UUID for cleanup.
type DomainRef struct {
	Name string
	UUID string
}

// CleanupOwnedHardStop force-stops only owned UUID handles.
// Foreign/neighbor UUIDs are never passed to Destroy.
func CleanupOwnedHardStop(ad *host.Adapter, owned []DomainRef, neighbors map[string]struct{}) ([]string, error) {
	var done []string
	for _, ref := range owned {
		if err := ValidateUUID(ref.UUID); err != nil {
			return done, fmt.Errorf("cleanup refuse: %w", err)
		}
		if _, bad := neighbors[ref.UUID]; bad {
			return done, fmt.Errorf("cleanup refuse: uuid %s is neighbor", ref.UUID)
		}
		if ref.Name == "" {
			return done, fmt.Errorf("cleanup refuse: empty name for %s", ref.UUID)
		}
		// Re-open by UUID ownership at mutation boundary.
		h, err := ad.Backend.OpenMutate(ref.Name, ref.UUID)
		if err != nil {
			pe, ok := err.(*policy.Error)
			if ok && pe.Code == domain.CodeNotFound {
				done = append(done, "absent:"+ref.UUID)
				continue
			}
			// Ownership mismatch — abort, do not destroy by name.
			return done, fmt.Errorf("cleanup ownership: %w", err)
		}
		if err := ad.Backend.Destroy(h); err != nil {
			return done, fmt.Errorf("destroy %s: %w", ref.UUID, err)
		}
		done = append(done, "destroyed:"+ref.UUID)
	}
	return done, nil
}

// PreserveDiagnostics writes a marker and copies note into diagnostics dir.
// On FAIL/ABORT the runner must call this and must NOT delete the directory.
// G4_QUAL_FAULT_EVIDENCE=preserve injects a write failure (CI/root-safe fault test).
func PreserveDiagnostics(dir, runID, status string, notes []string) error {
	if os.Getenv("G4_QUAL_FAULT_EVIDENCE") == "preserve" {
		return fmt.Errorf("injected evidence preserve fault")
	}
	if dir == "" {
		return fmt.Errorf("diagnostics_dir required to preserve")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	body := strings.Builder{}
	body.WriteString("run_id=" + runID + "\n")
	body.WriteString("status=" + status + "\n")
	body.WriteString("preserve=1\n")
	for _, n := range notes {
		body.WriteString(n)
		body.WriteString("\n")
	}
	path := filepath.Join(dir, "PRESERVE.txt")
	return os.WriteFile(path, []byte(body.String()), 0o644)
}

// NeighborSet builds a set from neighbor UUID list.
func NeighborSet(neighbors []string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, u := range neighbors {
		out[u] = struct{}{}
	}
	return out
}
