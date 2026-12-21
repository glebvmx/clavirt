package qual

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var forbiddenDBBasenames = map[string]struct{}{
	"platform.db": {},
	"kvm.db":      {},
	"prod.db":     {},
}

// ValidateDisposableDB fail-closed checks for a disposable qualification DB path.
// Basename-only checks are insufficient: path must sit under an allowed root,
// refuse symlink/alias components below that root, require disposable identity
// for existing files, and treat Stat errors other than ENOENT as failure.
// OS roots such as /tmp → /private/tmp on Darwin are allowed; aliases under the
// disposable suffix are not.
func ValidateDisposableDB(dbPath, policy string) error {
	if dbPath == "" {
		return fmt.Errorf("disposable_db required")
	}
	if !filepath.IsAbs(dbPath) {
		return fmt.Errorf("disposable_db must be absolute")
	}
	clean := filepath.Clean(dbPath)
	base := filepath.Base(clean)
	if _, bad := forbiddenDBBasenames[base]; bad {
		return fmt.Errorf("refuse shared DB basename %q", base)
	}
	if strings.Contains(base, "..") {
		return fmt.Errorf("refuse suspicious basename")
	}

	if policy == "" {
		if strings.HasPrefix(clean, OfflineTmpDBRootPrefix) || strings.HasPrefix(clean, "/tmp/g4-qual-") {
			policy = "tmp_offline"
		} else {
			policy = "canonical_host"
		}
	}

	root, err := allowedRoot(policy, clean)
	if err != nil {
		return err
	}

	rel, err := filepath.Rel(root, clean)
	if err != nil || strings.HasPrefix(rel, "..") || rel == ".." {
		return fmt.Errorf("path escapes allowed root %s", root)
	}

	// Refuse symlink/alias on any component below the allowed root (logical path).
	if err := refuseLogicalSymlinksBelow(root, rel); err != nil {
		return err
	}

	// Parent must be a real directory when it exists (not a symlink — already checked).
	parent := filepath.Dir(clean)
	pst, err := os.Lstat(parent)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("parent lstat: %w", err)
		}
		if policy == "canonical_host" {
			return fmt.Errorf("canonical parent missing: %s", parent)
		}
		// tmp_offline: parent may be created by runner.
	} else {
		if pst.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("parent is a symlink")
		}
		if !pst.IsDir() {
			return fmt.Errorf("parent is not a directory")
		}
	}

	st, err := os.Lstat(clean)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("db lstat: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("disposable_db is a symlink")
	}
	if st.IsDir() {
		return fmt.Errorf("disposable_db is a directory")
	}
	marker := clean + ".g4-disposable"
	mst, err := os.Lstat(marker)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("existing DB without disposable identity marker %s", marker)
		}
		return fmt.Errorf("marker lstat: %w", err)
	}
	if mst.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("disposable marker is a symlink")
	}
	raw, err := os.ReadFile(marker)
	if err != nil {
		return fmt.Errorf("read marker: %w", err)
	}
	if !strings.Contains(string(raw), "g4-qual-disposable=1") {
		return fmt.Errorf("marker missing g4-qual-disposable=1 identity")
	}
	return nil
}

func allowedRoot(policy, clean string) (string, error) {
	switch policy {
	case "tmp_offline":
		if !(strings.HasPrefix(clean, OfflineTmpDBRootPrefix) || strings.HasPrefix(clean, "/tmp/g4-qual-")) {
			return "", fmt.Errorf("tmp_offline db must be under /tmp/g4-qual-*")
		}
		return "/tmp", nil
	case "canonical_host":
		root := CanonicalHostDBRoot
		if r := os.Getenv("G4_QUAL_DB_ROOT"); r != "" {
			root = filepath.Clean(r)
		}
		return root, nil
	default:
		return "", fmt.Errorf("unknown db_root_policy %q", policy)
	}
}

func refuseLogicalSymlinksBelow(root, rel string) error {
	if rel == "" || rel == "." {
		return nil
	}
	cur := root
	for _, p := range strings.Split(rel, string(os.PathSeparator)) {
		if p == "" {
			continue
		}
		cur = filepath.Join(cur, p)
		st, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("lstat %s: %w", cur, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink component below allowed root: %s", cur)
		}
	}
	return nil
}

// EnsureDisposableMarker writes the identity sidecar for a disposable DB (runner only).
func EnsureDisposableMarker(dbPath string) error {
	marker := filepath.Clean(dbPath) + ".g4-disposable"
	return os.WriteFile(marker, []byte("g4-qual-disposable=1\n"), 0o600)
}
