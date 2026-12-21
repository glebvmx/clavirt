package qual

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/glebvmx/clavirt/internal/host"
)

// BackendKind names which DomainBackend implementation the harness used.
type BackendKind string

const (
	BackendStub    BackendKind = "stub_offline"
	BackendLibvirt BackendKind = "libvirt_cgo"
)

// BackendFactory constructs a DomainBackend only after admission gates + lifetime locks.
// Callers must not open libvirt RW connections before Run invokes the factory.
type BackendFactory func() (host.DomainBackend, error)

// RunConfig drives the qualification harness.
// StubOffline seeds in-memory domains and is not a live lifecycle proof.
// Libvirt mode: use BackendFactory (preferred) so connect happens after flags/locks;
// a pre-built Backend is only for injected test doubles after gates would have passed.
type RunConfig struct {
	Manifest Manifest
	DiagDir  string
	// Backend if nil and Kind stub → StubBackend. For libvirt prefer BackendFactory.
	Backend host.DomainBackend
	// BackendFactory is invoked only after live gates + runner/backend locks succeed.
	BackendFactory BackendFactory
	Kind           BackendKind
	// SeedStubDomains populates StubBackend from owned/neighbor UUIDs (stub mode only).
	SeedStubDomains bool
	// CleanupHardStopOnly documents honesty: Destroy on owned UUID handles only —
	// NOT full references/storage/undefine safety.
	CleanupHardStopOnly bool
}

// Run executes the qualification harness with lifetime locks and fail-closed guards.
func Run(cfg RunConfig) CheckResult {
	m := cfg.Manifest
	res := ValidateManifestStatic(m)
	diagDir := cfg.DiagDir
	if diagDir == "" {
		diagDir = m.DiagnosticsDir
	}
	if diagDir == "" && m.DisposableDB != "" {
		diagDir = filepath.Join(filepath.Dir(m.DisposableDB), "diagnostics-"+m.RunID)
	}

	failPreserve := func(status string) CheckResult {
		res.OK = false
		if status != "" {
			res.Status = status
		}
		if res.Status == "" || res.Status == "PASS" {
			res.Status = "FAIL"
		}
		if err := RequirePreserve(diagDir, m.RunID, res.Status, res.Errors); err != nil {
			res.Status = "ABORT"
			res.Checks = append(res.Checks, "FAIL evidence_preserve: "+err.Error())
			res.Errors = append(res.Errors, "evidence_preserve: "+err.Error())
		} else {
			res.Checks = append(res.Checks, "PASS evidence_preserve")
		}
		return res
	}

	if !res.OK {
		return failPreserve(res.Status)
	}

	check := func(name string, ok bool, detail string) {
		if ok {
			res.Checks = append(res.Checks, "PASS "+name)
			return
		}
		res.OK = false
		res.Status = "FAIL"
		res.Checks = append(res.Checks, "FAIL "+name+": "+detail)
		res.Errors = append(res.Errors, name+": "+detail)
	}

	kind := cfg.Kind
	if kind == "" {
		if cfg.Backend == nil {
			kind = BackendStub
		} else {
			kind = BackendLibvirt
		}
	}
	check("backend_kind_declared", kind == BackendStub || kind == BackendLibvirt, string(kind))

	policy := m.DBRootPolicy
	if err := ValidateDisposableDB(m.DisposableDB, policy); err != nil {
		check("disposable_db", false, err.Error())
	} else {
		check("disposable_db", true, "")
	}

	if err := os.MkdirAll(diagDir, 0o755); err != nil {
		check("diagnostics_dir", false, err.Error())
	} else {
		check("diagnostics_dir", true, "")
	}

	if len(res.Errors) > 0 {
		return failPreserve("FAIL")
	}

	// Session admission is mandatory for every Run (stub + libvirt) before any
	// runner/backend lock or backend open. Direct Go without supervise FD fails.
	if err := RequireSessionAdmission(); err != nil {
		check("session_admission", false, err.Error())
		return failPreserve("FAIL")
	}
	check("session_admission", true, SessionLockPath())

	runnerLock, err := AcquireExclusive(RunnerLockPath())
	if err != nil {
		check("runner_lock_lifetime", false, err.Error())
		return failPreserve("FAIL")
	}
	defer func() { _ = runnerLock.Unlock() }()
	check("runner_lock_lifetime", true, runnerLock.Path())

	backendLock, err := AcquireExclusive(BackendLockPath())
	if err != nil {
		check("backend_lock_lifetime", false, err.Error())
		return failPreserve("FAIL")
	}
	defer func() { _ = backendLock.Unlock() }()
	check("backend_lock_lifetime", true, backendLock.Path())

	liveEnv := os.Getenv("G4_LIBVIRT_LIVE") == "1"
	switch kind {
	case BackendStub:
		if m.AllowLiveConnect || liveEnv {
			check("stub_refuses_live_flags", false, "stub runner refuses allow_live_connect / G4_LIBVIRT_LIVE=1; use g4-qual-runner-libvirt on reviewed SHA")
			return failPreserve("FAIL")
		}
		check("stub_refuses_live_flags", true, "")
		check("not_live_lifecycle_proof", true, "stub_offline is wiring/guards only — not libvirt lifecycle qualification")
	case BackendLibvirt:
		if !m.AllowLiveConnect || !liveEnv {
			check("live_explicit_gate", false, "libvirt backend requires allow_live_connect and G4_LIBVIRT_LIVE=1")
			return failPreserve("FAIL")
		}
		if m.LibvirtURI == "" {
			check("live_uri", false, "libvirt_uri required")
			return failPreserve("FAIL")
		}
		check("live_explicit_gate", true, "")
		check("wiring_sha_gate", os.Getenv("G4_QUAL_WIRING_SHA") != "", "set G4_QUAL_WIRING_SHA to the reviewed exact commit SHA before live")
		if os.Getenv("G4_QUAL_WIRING_SHA") == "" {
			return failPreserve("FAIL")
		}
		if cfg.BackendFactory == nil && cfg.Backend == nil {
			check("backend_factory", false, "libvirt kind requires BackendFactory (connect after gates) or test Backend")
			return failPreserve("FAIL")
		}
	}

	if err := os.MkdirAll(filepath.Dir(m.DisposableDB), 0o755); err != nil {
		check("db_parent", false, err.Error())
		return failPreserve("FAIL")
	}
	if err := EnsureDisposableMarker(m.DisposableDB); err != nil {
		check("db_marker", false, err.Error())
		return failPreserve("FAIL")
	}
	if _, err := os.Stat(m.DisposableDB); os.IsNotExist(err) {
		if err := os.WriteFile(m.DisposableDB, []byte{}, 0o600); err != nil {
			check("db_create", false, err.Error())
			return failPreserve("FAIL")
		}
	}
	check("db_ready", true, "")

	// Connect only after locks + admission gates (never before).
	var backend host.DomainBackend = cfg.Backend
	if cfg.BackendFactory != nil {
		b, err := cfg.BackendFactory()
		if err != nil {
			check("backend_factory_open", false, err.Error())
			return failPreserve("FAIL")
		}
		backend = b
		if c, ok := backend.(interface{ Close() error }); ok {
			defer func() { _ = c.Close() }()
		}
		check("backend_factory_open", true, "after_gates_and_locks")
	}

	var stub *host.StubBackend
	if backend == nil {
		stub = host.NewStubBackend()
		backend = stub
		cfg.SeedStubDomains = true
		kind = BackendStub
	}
	if s, ok := backend.(*host.StubBackend); ok {
		stub = s
	}

	ad := host.NewAdapter(backend)
	ad.PollInterval = time.Millisecond
	ad.WaitTimeout = 200 * time.Millisecond
	if kind == BackendLibvirt {
		ad.WaitTimeout = 30 * time.Second
		ad.PollInterval = 200 * time.Millisecond
	}

	ownedRefs, err := ownedDomainRefs(m)
	if err != nil {
		check("owned_domain_refs", false, err.Error())
		return failPreserve("FAIL")
	}
	check("owned_domain_refs", true, fmt.Sprintf("n=%d", len(ownedRefs)))

	neighbors := NeighborSet(m.NeighborUUIDsRO)

	if cfg.SeedStubDomains {
		if stub == nil {
			check("seed_stub", false, "SeedStubDomains set but backend is not StubBackend")
			return failPreserve("FAIL")
		}
		for i, ref := range ownedRefs {
			name := ref.Name
			if name == "" {
				name = fmt.Sprintf("g4-owned-%d", i)
				ownedRefs[i].Name = name
			}
			stub.Put(name, ref.UUID, "shutoff")
		}
		for i, u := range m.NeighborUUIDsRO {
			stub.Put(fmt.Sprintf("g4-neighbor-%d", i), u, "running")
		}
		check("seed_stub_domains", true, "")
	}

	for _, ref := range ownedRefs {
		if _, err := ad.Start(ref.Name, ref.UUID); err != nil {
			check("owned_start:"+ref.UUID, false, err.Error())
			return failPreserve("FAIL")
		}
		check("owned_start:"+ref.UUID, true, "")
	}

	if os.Getenv("G4_QUAL_FORCE_FAIL") == "1" {
		check("forced_fail", false, "G4_QUAL_FORCE_FAIL=1")
		return failPreserve("FAIL")
	}

	if m.CleanupByOwnership {
		done, err := CleanupOwnedHardStop(ad, ownedRefs, neighbors)
		if err != nil {
			check("cleanup_owned_hardstop", false, err.Error())
			return failPreserve("FAIL")
		}
		// Honesty: hard-stop Destroy only — not undefine/storage/references sweep.
		check("cleanup_owned_hardstop", true, fmt.Sprintf("%v", done))
		check("cleanup_not_full_storage_safety", true, "hard-stop only; references/storage/undefine out of scope for this harness step")
	}

	if stub != nil {
		ownedSet := map[string]struct{}{}
		for _, u := range m.OwnedUUIDs {
			ownedSet[u] = struct{}{}
		}
		for _, ref := range ownedRefs {
			ownedSet[ref.UUID] = struct{}{}
		}
		var bad []string
		for _, u := range stub.SnapshotMutatedUUIDs() {
			if _, ok := ownedSet[u]; !ok {
				bad = append(bad, u)
			}
		}
		check("zero_foreign_mutations", len(bad) == 0, fmt.Sprintf("%v", bad))
		for i, u := range m.NeighborUUIDsRO {
			r, err := stub.Lookup(fmt.Sprintf("g4-neighbor-%d", i))
			if err != nil || !r.Present || r.UUID != u || r.State != "running" {
				check("neighbor_untouched:"+u, false, fmt.Sprintf("%+v %v", r, err))
			} else {
				check("neighbor_untouched:"+u, true, "")
			}
		}
	}

	if len(res.Errors) > 0 {
		return failPreserve("FAIL")
	}
	if err := WritePassNote(diagDir, m.RunID); err != nil {
		check("evidence_pass_note", false, err.Error())
		res.OK = false
		res.Status = "ABORT"
		if perr := RequirePreserve(diagDir, m.RunID, "ABORT", res.Errors); perr != nil {
			res.Checks = append(res.Checks, "FAIL evidence_preserve: "+perr.Error())
			res.Errors = append(res.Errors, "evidence_preserve: "+perr.Error())
		}
		return res
	}
	check("evidence_pass_note", true, "")
	res.OK = true
	res.Status = "PASS"
	return res
}

// RunOffline is the pure-Go stub harness (not live lifecycle proof).
func RunOffline(m Manifest, diagDir string) CheckResult {
	return Run(RunConfig{
		Manifest:            m,
		DiagDir:             diagDir,
		Kind:                BackendStub,
		SeedStubDomains:     true,
		CleanupHardStopOnly: true,
	})
}

func ownedDomainRefs(m Manifest) ([]DomainRef, error) {
	if len(m.OwnedDomains) > 0 {
		var out []DomainRef
		for _, d := range m.OwnedDomains {
			if d.Name == "" || d.UUID == "" {
				return nil, fmt.Errorf("owned_domains entries require name and uuid")
			}
			if err := ValidateUUID(d.UUID); err != nil {
				return nil, err
			}
			out = append(out, DomainRef{Name: d.Name, UUID: d.UUID})
		}
		return out, nil
	}
	var out []DomainRef
	for i, u := range m.OwnedUUIDs {
		if err := ValidateUUID(u); err != nil {
			return nil, err
		}
		name := ""
		if i < len(m.OwnedNames) {
			name = m.OwnedNames[i]
		}
		out = append(out, DomainRef{Name: name, UUID: u})
	}
	return out, nil
}
