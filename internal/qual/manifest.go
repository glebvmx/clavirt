package qual

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Canonical host paths for G4 qualification.
const (
	CanonicalLockDir           = "/run/kvm-platform"
	CanonicalSessionLockName   = "g4-mutate-session.lock"
	CanonicalRunnerLockName    = "g4-qual.runner.lock"
	CanonicalBackendLockName   = "g4-qual.backend.lock"
	CanonicalHostDBRoot        = "/var/lib/kvm-platform/g4-qual"
	OfflineTmpDBRootPrefix     = "/tmp/g4-qual-"
	EnvSessionFD               = "G4_MUTATE_SESSION_FD"
	EnvSupervisorPID           = "G4_MUTATE_SUPERVISOR_PID"
)

var uuidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Manifest is the qualification run declaration.
// OwnedDomain binds a libvirt domain name to an owned UUID (required for live wiring).
type OwnedDomain struct {
	Name string `json:"name"`
	UUID string `json:"uuid"`
	// ExpectPresent overrides OwnedAbsentOK for this entry (RO baseline).
	// nil → use OwnedAbsentOK / default (must be present unless OwnedAbsentOK).
	ExpectPresent *bool `json:"expect_present,omitempty"`
}

type Manifest struct {
	RunID              string   `json:"run_id"`
	DisposableDB       string   `json:"disposable_db"`
	DiagnosticsDir     string   `json:"diagnostics_dir,omitempty"`
	LockPath           string   `json:"lock_path,omitempty"` // deprecated: must be empty or equal canonical runner lock
	OwnedUUIDs         []string `json:"owned_uuids"`
	// OwnedNames optional parallel names for OwnedUUIDs (stub may synthesize).
	OwnedNames []string `json:"owned_names,omitempty"`
	// OwnedDomains preferred for live libvirt wiring (name+uuid).
	OwnedDomains []OwnedDomain `json:"owned_domains,omitempty"`
	// OwnedAbsentOK: RO baseline may treat missing owned domains as expected (pre-mutate).
	OwnedAbsentOK      bool     `json:"owned_absent_ok,omitempty"`
	NeighborUUIDsRO    []string `json:"neighbor_uuids_readonly"`
	LibvirtURI         string   `json:"libvirt_uri,omitempty"`
	AllowLiveConnect   bool     `json:"allow_live_connect,omitempty"`
	PreserveFailAbort  bool     `json:"preserve_fail_abort"`
	CleanupByOwnership bool     `json:"cleanup_by_ownership"`
	// DBRootPolicy: "canonical_host" (default for live) or "tmp_offline" (CI/dev).
	DBRootPolicy string `json:"db_root_policy,omitempty"`
}

type CheckResult struct {
	OK     bool     `json:"ok"`
	Status string   `json:"status"` // PASS | FAIL | ABORT
	Checks []string `json:"checks"`
	Errors []string `json:"errors"`
	RunID  string   `json:"run_id"`
}

func LoadManifest(path string) (Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func LockDir() string {
	if d := os.Getenv("G4_QUAL_LOCK_DIR"); d != "" {
		return filepath.Clean(d)
	}
	return CanonicalLockDir
}

func SessionLockPath() string {
	return filepath.Join(LockDir(), CanonicalSessionLockName)
}

func RunnerLockPath() string {
	return filepath.Join(LockDir(), CanonicalRunnerLockName)
}

func BackendLockPath() string {
	return filepath.Join(LockDir(), CanonicalBackendLockName)
}

func ValidateUUID(u string) error {
	if strings.TrimSpace(u) == "" {
		return fmt.Errorf("empty uuid")
	}
	if !uuidRe.MatchString(u) {
		return fmt.Errorf("invalid uuid format: %q", u)
	}
	return nil
}

// ValidateManifestStatic checks declaration fields (no flock, no live connect).
func ValidateManifestStatic(m Manifest) CheckResult {
	res := CheckResult{RunID: m.RunID, Checks: []string{}, Errors: []string{}}
	check := func(name string, ok bool, detail string) {
		if ok {
			res.Checks = append(res.Checks, "PASS "+name)
			return
		}
		res.Checks = append(res.Checks, "FAIL "+name+": "+detail)
		res.Errors = append(res.Errors, name+": "+detail)
	}

	check("run_id_nonempty", m.RunID != "", "run_id required")
	check("disposable_db_set", m.DisposableDB != "", "disposable_db required")
	check("preserve_fail_abort_flag", m.PreserveFailAbort, "preserve_fail_abort must be true (runner must honor)")
	check("cleanup_by_ownership_flag", m.CleanupByOwnership, "cleanup_by_ownership must be true (runner must honor)")

	policy := m.DBRootPolicy
	if policy == "" {
		if strings.HasPrefix(filepath.Clean(m.DisposableDB), OfflineTmpDBRootPrefix) ||
			strings.HasPrefix(filepath.Clean(m.DisposableDB), "/tmp/g4-qual-") {
			policy = "tmp_offline"
		} else {
			policy = "canonical_host"
		}
	}
	check("db_root_policy", policy == "tmp_offline" || policy == "canonical_host", "db_root_policy must be tmp_offline|canonical_host")

	if m.LockPath != "" {
		want := RunnerLockPath()
		check("lock_path_canonical", filepath.Clean(m.LockPath) == want,
			fmt.Sprintf("lock_path must be empty or equal canonical %s (got %s)", want, m.LockPath))
	} else {
		check("lock_path_canonical", true, "")
	}

	ownedList := append([]string{}, m.OwnedUUIDs...)
	for _, d := range m.OwnedDomains {
		ownedList = append(ownedList, d.UUID)
	}
	if len(ownedList) == 0 {
		check("owned_uuids", false, "owned_uuids or owned_domains required")
	} else {
		seen := map[string]struct{}{}
		dup := false
		bad := false
		for _, u := range ownedList {
			if err := ValidateUUID(u); err != nil {
				bad = true
			}
			if _, ok := seen[u]; ok {
				dup = true
			}
			seen[u] = struct{}{}
		}
		check("owned_uuids_format", !bad, "owned uuids must be non-empty RFC4122 UUIDs")
		check("owned_uuids_unique", !dup, "owned uuids must be unique")
	}

	if len(m.NeighborUUIDsRO) == 0 {
		check("neighbors_listed", false, "list read-only neighbor UUIDs for baseline")
	} else {
		seenN := map[string]struct{}{}
		bad := false
		dup := false
		for _, u := range m.NeighborUUIDsRO {
			if err := ValidateUUID(u); err != nil {
				bad = true
			}
			if _, ok := seenN[u]; ok {
				dup = true
			}
			seenN[u] = struct{}{}
		}
		check("neighbor_uuids_format", !bad, "neighbor_uuids_readonly must be RFC4122 UUIDs")
		check("neighbor_uuids_unique", !dup, "neighbor_uuids_readonly must be unique")
	}

	owned := map[string]struct{}{}
	for _, u := range m.OwnedUUIDs {
		owned[u] = struct{}{}
	}
	overlap := false
	for _, n := range m.NeighborUUIDsRO {
		if _, ok := owned[n]; ok {
			overlap = true
		}
	}
	check("neighbors_disjoint", !overlap, "neighbor_uuids_readonly overlaps owned_uuids")

	liveEnv := os.Getenv("G4_LIBVIRT_LIVE") == "1"
	if m.AllowLiveConnect || liveEnv {
		check("live_explicit", liveEnv && m.AllowLiveConnect, "both allow_live_connect and G4_LIBVIRT_LIVE=1 required")
		check("live_uri", m.LibvirtURI != "", "libvirt_uri required when live enabled")
	} else {
		check("live_disabled_default", m.LibvirtURI == "" || !liveEnv, "live URI ignored without G4_LIBVIRT_LIVE=1")
	}

	if len(res.Errors) > 0 {
		res.OK = false
		res.Status = "FAIL"
		return res
	}
	res.OK = true
	res.Status = "PASS"
	return res
}
