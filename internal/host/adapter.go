package host

import (
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Adapter implements Runtime over DomainBackend (direct libvirt contract, ADR-007).
// Offline tests inject StubBackend; live CGO connect is out of band.
// Mutations open a UUID-bound MutateHandle and pass that same handle to Create/Shutdown/Destroy
// so a name reuse between lookup and mutate cannot hit a foreign domain.
type Adapter struct {
	Backend DomainBackend
	// PollInterval used by Wait* (tests may set tiny values).
	PollInterval time.Duration
	// WaitTimeout bounds WaitShutoff / WaitRunning.
	WaitTimeout time.Duration
}

func NewAdapter(b DomainBackend) *Adapter {
	if b == nil {
		b = NewStubBackend()
	}
	return &Adapter{
		Backend:      b,
		PollInterval: 50 * time.Millisecond,
		WaitTimeout:  5 * time.Second,
	}
}

func (a *Adapter) openOwned(name, expectUUID string) (MutateHandle, LookupResult, error) {
	if err := requireExpectUUID(expectUUID); err != nil {
		return MutateHandle{}, LookupResult{}, err
	}
	h, err := a.Backend.OpenMutate(name, expectUUID)
	if err != nil {
		return MutateHandle{}, LookupResult{}, err
	}
	r, err := a.Backend.LookupByUUID(h.UUID)
	if err != nil {
		return MutateHandle{}, r, err
	}
	if !r.Present {
		return MutateHandle{}, r, &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing",
			Details: map[string]any{"uuid": h.UUID, "signal": "NO_DOMAIN"},
		}
	}
	if err := checkOwnership(r.UUID, expectUUID); err != nil {
		return MutateHandle{}, r, err
	}
	return h, r, nil
}

func (a *Adapter) toSnapshot(r LookupResult) Snapshot {
	if !r.Present {
		return Snapshot{Name: r.Name, State: "missing", UUID: r.UUID}
	}
	return Snapshot{Name: r.Name, State: r.State, UUID: r.UUID}
}

// FindByUUID is a read-only lookup for enroll-existing. It does not Start/Stop/Undefine.
func (a *Adapter) FindByUUID(uuid string) (Snapshot, error) {
	if err := requireExpectUUID(uuid); err != nil {
		return Snapshot{}, err
	}
	r, err := a.Backend.LookupByUUID(uuid)
	if err != nil {
		return a.toSnapshot(r), err
	}
	if !r.Present {
		return a.toSnapshot(r), &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing",
			Details: map[string]any{"uuid": uuid, "signal": "NO_DOMAIN"},
		}
	}
	if err := checkOwnership(r.UUID, uuid); err != nil {
		return a.toSnapshot(r), err
	}
	return a.toSnapshot(r), nil
}

func (a *Adapter) Stop(name, expectUUID string) (Snapshot, error) {
	h, r, err := a.openOwned(name, expectUUID)
	if err != nil {
		return a.toSnapshot(r), err
	}
	if r.State == "shutoff" {
		return a.toSnapshot(r), nil
	}
	if err := a.Backend.Shutdown(h); err != nil {
		return Snapshot{}, err
	}
	r2, err := a.Backend.LookupByUUID(h.UUID)
	if err != nil {
		return a.toSnapshot(r2), err
	}
	if !r2.Present {
		return a.toSnapshot(r2), &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing after shutdown",
			Details: map[string]any{"uuid": h.UUID, "signal": "NO_DOMAIN"},
		}
	}
	if r2.State == "running" {
		r2.State = "stopping"
	}
	return a.toSnapshot(r2), nil
}

func (a *Adapter) WaitShutoff(name, expectUUID string) (Snapshot, error) {
	deadline := time.Now().Add(a.waitTimeout())
	var last Snapshot
	for time.Now().Before(deadline) {
		r, err := a.lookupOwnedByUUID(name, expectUUID)
		if err != nil {
			return a.toSnapshot(r), err
		}
		last = a.toSnapshot(r)
		if r.State == "shutoff" {
			return last, nil
		}
		time.Sleep(a.poll())
	}
	return last, ShutoffWaitTimeout(name, expectUUID, last.State)
}

func (a *Adapter) Start(name, expectUUID string) (Snapshot, error) {
	h, r, err := a.openOwned(name, expectUUID)
	if err != nil {
		return a.toSnapshot(r), err
	}
	if r.State == "running" {
		return a.toSnapshot(r), nil
	}
	if err := a.Backend.Create(h); err != nil {
		return Snapshot{}, err
	}
	r2, err := a.Backend.LookupByUUID(h.UUID)
	if err != nil {
		return a.toSnapshot(r2), err
	}
	if !r2.Present {
		return a.toSnapshot(r2), &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing after create",
			Details: map[string]any{"uuid": h.UUID, "signal": "NO_DOMAIN"},
		}
	}
	if r2.State != "running" {
		r2.State = "starting"
	}
	return a.toSnapshot(r2), nil
}

func (a *Adapter) WaitRunning(name, expectUUID string) (Snapshot, error) {
	deadline := time.Now().Add(a.waitTimeout())
	var last Snapshot
	for time.Now().Before(deadline) {
		r, err := a.lookupOwnedByUUID(name, expectUUID)
		if err != nil {
			return a.toSnapshot(r), err
		}
		last = a.toSnapshot(r)
		if r.State == "running" {
			return last, nil
		}
		time.Sleep(a.poll())
	}
	return last, &policy.Error{
		Code:    domain.CodeUnknownState,
		Message: "domain did not reach running",
		Details: map[string]any{"name": name, "uuid": expectUUID, "last_state": last.State},
	}
}

func (a *Adapter) Destroy(name, expectUUID string) (Snapshot, error) {
	h, r, err := a.openOwned(name, expectUUID)
	if err != nil {
		return a.toSnapshot(r), err
	}
	if r.State == "shutoff" {
		return a.toSnapshot(r), nil
	}
	if err := a.Backend.Destroy(h); err != nil {
		return Snapshot{}, err
	}
	r2, err := a.Backend.LookupByUUID(h.UUID)
	if err != nil {
		return a.toSnapshot(r2), err
	}
	if !r2.Present {
		return a.toSnapshot(r2), &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing after destroy",
			Details: map[string]any{"uuid": h.UUID, "signal": "NO_DOMAIN"},
		}
	}
	r2.State = "shutoff"
	return a.toSnapshot(r2), nil
}

func (a *Adapter) Undefine(name, expectUUID string) (Snapshot, error) {
	h, r, err := a.openOwned(name, expectUUID)
	if err != nil {
		// Already absent is success for GC idempotency (NO_DOMAIN / not found).
		if pe, ok := err.(*policy.Error); ok && pe.Code == domain.CodeNotFound {
			return Snapshot{Name: name, State: "missing", UUID: expectUUID}, nil
		}
		return a.toSnapshot(r), err
	}
	// Fail-closed: never hard-destroy inside Undefine; quarantine must have reached shutoff.
	if r.State != "shutoff" {
		return a.toSnapshot(r), &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "refuse undefine unless domain shutoff",
			Details: map[string]any{"state": r.State, "uuid": expectUUID},
		}
	}
	if err := a.Backend.Undefine(h); err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Name: name, State: "missing", UUID: expectUUID}, nil
}

// UndefineEraseNVRAM is GC-only after preflight listed an owned kind=nvram volume.
func (a *Adapter) UndefineEraseNVRAM(name, expectUUID string) (Snapshot, error) {
	h, r, err := a.openOwned(name, expectUUID)
	if err != nil {
		if pe, ok := err.(*policy.Error); ok && pe.Code == domain.CodeNotFound {
			return Snapshot{Name: name, State: "missing", UUID: expectUUID}, nil
		}
		return a.toSnapshot(r), err
	}
	if r.State != "shutoff" {
		return a.toSnapshot(r), &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "refuse undefine-nvram unless domain shutoff",
			Details: map[string]any{"state": r.State, "uuid": expectUUID},
		}
	}
	if err := a.Backend.UndefineEraseNVRAM(h); err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Name: name, State: "missing", UUID: expectUUID}, nil
}

// lookupOwnedByUUID prefers UUID identity (avoids name-reuse during Wait*).
func (a *Adapter) lookupOwnedByUUID(name, expectUUID string) (LookupResult, error) {
	if err := requireExpectUUID(expectUUID); err != nil {
		return LookupResult{}, err
	}
	r, err := a.Backend.LookupByUUID(expectUUID)
	if err != nil {
		return r, err
	}
	if !r.Present {
		// Fall back once: OpenMutate surfaces NO_DOMAIN with name for contract details.
		if _, err := a.Backend.OpenMutate(name, expectUUID); err != nil {
			return LookupResult{Present: false, Name: name, UUID: expectUUID}, err
		}
		return LookupResult{Present: false, Name: name, UUID: expectUUID}, &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing",
			Details: map[string]any{"name": name, "uuid": expectUUID, "signal": "NO_DOMAIN"},
		}
	}
	if err := checkOwnership(r.UUID, expectUUID); err != nil {
		return r, err
	}
	return r, nil
}

func (a *Adapter) poll() time.Duration {
	if a.PollInterval > 0 {
		return a.PollInterval
	}
	return 50 * time.Millisecond
}

func (a *Adapter) waitTimeout() time.Duration {
	if a.WaitTimeout > 0 {
		return a.WaitTimeout
	}
	return 5 * time.Second
}

// Inspect is read-only (LookupByUUID only). Does not OpenMutate / Stop / Destroy.
func (a *Adapter) Inspect(name, expectUUID string) (Snapshot, error) {
	if err := requireExpectUUID(expectUUID); err != nil {
		return Snapshot{}, err
	}
	r, err := a.Backend.LookupByUUID(expectUUID)
	if err != nil {
		return a.toSnapshot(r), err
	}
	if !r.Present {
		return a.toSnapshot(r), &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing",
			Details: map[string]any{"name": name, "uuid": expectUUID, "signal": "NO_DOMAIN"},
		}
	}
	if err := checkOwnership(r.UUID, expectUUID); err != nil {
		return a.toSnapshot(r), err
	}
	if name != "" && r.Name != "" && r.Name != name {
		return a.toSnapshot(r), &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "domain name mismatch",
			Details: map[string]any{"expect_name": name, "actual_name": r.Name, "uuid": expectUUID},
		}
	}
	return a.toSnapshot(r), nil
}
