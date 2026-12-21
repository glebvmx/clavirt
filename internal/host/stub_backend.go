package host

import (
	"fmt"
	"sync"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// StubBackend is an offline DomainBackend for contract tests (no libvirt/CGO).
type StubBackend struct {
	mu       sync.Mutex
	Domains  map[string]LookupResult // by name
	ByUUID   map[string]string       // uuid -> name
	Gen      map[string]string       // uuid -> generation token
	// LookupErrNonNoDomain, when set for a name, simulates a non-NO_DOMAIN libvirt error.
	LookupErrNonNoDomain map[string]error
	FailCreate           bool
	FailShutdown         bool
	FailDestroy          bool
	Calls                []string
	MutatedUUIDs         []string // audit which UUIDs received Create/Shutdown/Destroy
	// XMLByName optional domain XML for GetXMLDesc (cold-migrate offline inactive contract).
	// Stub does not model live vs inactive dump flags — production path uses GetInactiveXMLDesc.
	XMLByName map[string]string
}

func NewStubBackend() *StubBackend {
	return &StubBackend{
		Domains:              map[string]LookupResult{},
		ByUUID:               map[string]string{},
		Gen:                  map[string]string{},
		LookupErrNonNoDomain: map[string]error{},
	}
}

func (s *StubBackend) Put(name, uuid, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putLocked(name, uuid, state)
}

func (s *StubBackend) putLocked(name, uuid, state string) {
	// Drop previous name binding for this uuid.
	if old, ok := s.ByUUID[uuid]; ok && old != name {
		delete(s.Domains, old)
	}
	// If name previously pointed at another uuid, clear reverse index.
	if prev, ok := s.Domains[name]; ok && prev.UUID != "" && prev.UUID != uuid {
		delete(s.ByUUID, prev.UUID)
		delete(s.Gen, prev.UUID)
	}
	s.Domains[name] = LookupResult{Present: true, Name: name, UUID: uuid, State: state}
	s.ByUUID[uuid] = name
	if _, ok := s.Gen[uuid]; !ok {
		s.Gen[uuid] = fmt.Sprintf("gen-%s-1", uuid)
	}
}

// ReplaceNameBinding simulates TOCTOU: same name now refers to a different UUID.
// The previous UUID is relocated under relocatedName (if non-empty) so UUID identity
// remains resolvable — a name-only mutate would hit newUUID (foreign).
func (s *StubBackend) ReplaceNameBinding(name, newUUID, state, relocatedName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.Domains[name]; ok && prev.UUID != "" {
		delete(s.Domains, name)
		if relocatedName != "" {
			prev.Name = relocatedName
			s.Domains[relocatedName] = prev
			s.ByUUID[prev.UUID] = relocatedName
		} else {
			delete(s.ByUUID, prev.UUID)
		}
	}
	s.Domains[name] = LookupResult{Present: true, Name: name, UUID: newUUID, State: state}
	s.ByUUID[newUUID] = name
	if _, ok := s.Gen[newUUID]; !ok {
		s.Gen[newUUID] = fmt.Sprintf("gen-%s-1", newUUID)
	}
}

func (s *StubBackend) Lookup(name string) (LookupResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "lookup:"+name)
	if err, ok := s.LookupErrNonNoDomain[name]; ok && err != nil {
		return LookupResult{}, err
	}
	r, ok := s.Domains[name]
	if !ok || !r.Present {
		return LookupResult{Present: false, Name: name}, nil
	}
	return r, nil
}

func (s *StubBackend) LookupByUUID(uuid string) (LookupResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "lookup_uuid:"+uuid)
	name, ok := s.ByUUID[uuid]
	if !ok {
		return LookupResult{Present: false, UUID: uuid}, nil
	}
	r, ok := s.Domains[name]
	if !ok || !r.Present || r.UUID != uuid {
		return LookupResult{Present: false, UUID: uuid}, nil
	}
	return r, nil
}

func (s *StubBackend) OpenMutate(name, expectUUID string) (MutateHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "open_mutate:"+name)
	if err := requireExpectUUID(expectUUID); err != nil {
		return MutateHandle{}, err
	}
	if err, ok := s.LookupErrNonNoDomain[name]; ok && err != nil {
		return MutateHandle{}, err
	}
	r, ok := s.Domains[name]
	if !ok || !r.Present {
		return MutateHandle{}, &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing",
			Details: map[string]any{"signal": "NO_DOMAIN", "name": name},
		}
	}
	if err := checkOwnership(r.UUID, expectUUID); err != nil {
		return MutateHandle{}, err
	}
	tok := s.Gen[r.UUID]
	return MutateHandle{Name: r.Name, UUID: r.UUID, Token: tok}, nil
}

func (s *StubBackend) resolveHandle(h MutateHandle) (LookupResult, error) {
	// Prefer UUID identity (libvirt LookupByUUID equivalent).
	name, ok := s.ByUUID[h.UUID]
	if !ok {
		return LookupResult{}, handleMismatch(h, "", "")
	}
	r, ok := s.Domains[name]
	if !ok || !r.Present || r.UUID != h.UUID {
		return LookupResult{}, handleMismatch(h, r.UUID, name)
	}
	if h.Token != "" && s.Gen[h.UUID] != h.Token {
		return LookupResult{}, handleMismatch(h, r.UUID, name)
	}
	// Name on handle is informational; UUID wins. Detect name reuse for diagnostics.
	if h.Name != "" && h.Name != name {
		// Name moved away but UUID still exists under new name — still OK to mutate by UUID.
		_ = h.Name
	}
	return r, nil
}

func (s *StubBackend) Create(h MutateHandle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "create:"+h.UUID)
	if s.FailCreate {
		return &policy.Error{Code: domain.CodeUnknownState, Message: "stub create failed"}
	}
	r, err := s.resolveHandle(h)
	if err != nil {
		return err
	}
	r.State = "running"
	s.Domains[r.Name] = r
	s.MutatedUUIDs = append(s.MutatedUUIDs, h.UUID)
	return nil
}

func (s *StubBackend) Shutdown(h MutateHandle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "shutdown:"+h.UUID)
	if s.FailShutdown {
		return &policy.Error{Code: domain.CodeUnknownState, Message: "stub shutdown failed"}
	}
	r, err := s.resolveHandle(h)
	if err != nil {
		return err
	}
	r.State = "shutoff"
	s.Domains[r.Name] = r
	s.MutatedUUIDs = append(s.MutatedUUIDs, h.UUID)
	return nil
}

func (s *StubBackend) Destroy(h MutateHandle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "destroy:"+h.UUID)
	if s.FailDestroy {
		return &policy.Error{Code: domain.CodeUnknownState, Message: "stub destroy failed"}
	}
	r, err := s.resolveHandle(h)
	if err != nil {
		return err
	}
	r.State = "shutoff"
	s.Domains[r.Name] = r
	s.MutatedUUIDs = append(s.MutatedUUIDs, h.UUID)
	return nil
}

func (s *StubBackend) Undefine(h MutateHandle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "undefine:"+h.UUID)
	r, err := s.resolveHandle(h)
	if err != nil {
		return err
	}
	if r.State != "shutoff" {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "stub refuse undefine unless shutoff",
			Details: map[string]any{"state": r.State},
		}
	}
	delete(s.Domains, r.Name)
	delete(s.ByUUID, h.UUID)
	if r.UUID != "" && r.UUID != h.UUID {
		delete(s.ByUUID, r.UUID)
	}
	s.MutatedUUIDs = append(s.MutatedUUIDs, h.UUID)
	return nil
}

func (s *StubBackend) GetXMLDesc(name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "get_xml:"+name)
	if err, ok := s.LookupErrNonNoDomain[name]; ok && err != nil {
		return "", err
	}
	r, ok := s.Domains[name]
	if !ok || !r.Present {
		return "", &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing",
			Details: map[string]any{"signal": "NO_DOMAIN", "name": name},
		}
	}
	if s.XMLByName != nil {
		if xml, ok := s.XMLByName[name]; ok {
			return xml, nil
		}
	}
	return "", &policy.Error{
		Code:    domain.CodeNotFound,
		Message: "stub domain XML not configured",
		Details: map[string]any{"name": name},
	}
}

func (s *StubBackend) UndefineEraseNVRAM(h MutateHandle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "undefine_nvram:"+h.UUID)
	r, err := s.resolveHandle(h)
	if err != nil {
		return err
	}
	if r.State != "shutoff" {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "stub refuse undefine-nvram unless shutoff",
			Details: map[string]any{"state": r.State},
		}
	}
	delete(s.Domains, r.Name)
	delete(s.ByUUID, h.UUID)
	if r.UUID != "" && r.UUID != h.UUID {
		delete(s.ByUUID, r.UUID)
	}
	s.MutatedUUIDs = append(s.MutatedUUIDs, h.UUID)
	return nil
}

// NonNoDomainError is a helper for contract tests (e.g. VIR_ERR_SYSTEM_ERROR).
func NonNoDomainError(msg string) error {
	return &policy.Error{
		Code:    domain.CodeUnknownState,
		Message: msg,
		Details: map[string]any{"libvirt_code": "NOT_NO_DOMAIN"},
	}
}

// ForeignMutations returns mutated UUIDs not equal to ownedUUID (for race assertions).
func (s *StubBackend) ForeignMutations(ownedUUID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, u := range s.MutatedUUIDs {
		if u != ownedUUID {
			out = append(out, u)
		}
	}
	return out
}

// SnapshotMutatedUUIDs returns a copy of mutation audit UUIDs.
func (s *StubBackend) SnapshotMutatedUUIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.MutatedUUIDs))
	copy(out, s.MutatedUUIDs)
	return out
}
