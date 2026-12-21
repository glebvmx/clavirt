// Package host holds host runtime adapters for G4 (fake first; libvirt later).
package host

import (
	"sync"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

type Snapshot struct {
	Name  string
	State string // missing | running | shutoff | stopping | starting
	UUID  string
}

// Runtime is the host mutation surface used by the executor.
type Runtime interface {
	Stop(name string, expectUUID string) (Snapshot, error)
	WaitShutoff(name string, expectUUID string) (Snapshot, error)
	Start(name string, expectUUID string) (Snapshot, error)
	WaitRunning(name string, expectUUID string) (Snapshot, error)
	// Undefine removes domain metadata after shutoff (disks not implied).
	Undefine(name string, expectUUID string) (Snapshot, error)
	// Destroy is hard power-off (not storage delete).
	Destroy(name string, expectUUID string) (Snapshot, error)
	// Inspect is read-only UUID/name/state. Must not Stop/Destroy/Create.
	Inspect(name string, expectUUID string) (Snapshot, error)
}

// Fake is an in-memory host for unit tests (no libvirt).
type Fake struct {
	mu      sync.Mutex
	Domains map[string]Snapshot
	FailAt  string
	// FailCode / FailMessage customize FailAt errors (default unknown_state).
	FailCode    domain.Code
	FailMessage string
	Calls       []string
	StopN       int
	StartN      int
	// WaitShutoffFailRemaining fails that many WaitShutoff calls, then succeeds.
	WaitShutoffFailRemaining int
	// StartHold blocks inside Start after counting the call (deterministic race tests).
	StartHold    chan struct{}
	StartEntered chan struct{}
}

func NewFake() *Fake {
	return &Fake{Domains: map[string]Snapshot{}}
}

func (f *Fake) StartCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.StartN
}

func (f *Fake) failErr(defaultMsg string) error {
	code := f.FailCode
	if code == "" {
		code = domain.CodeUnknownState
	}
	msg := f.FailMessage
	if msg == "" {
		msg = defaultMsg
	}
	return &policy.Error{Code: code, Message: msg}
}

func (f *Fake) ensure(name string) Snapshot {
	if f.Domains == nil {
		f.Domains = map[string]Snapshot{}
	}
	s, ok := f.Domains[name]
	if !ok {
		return Snapshot{Name: name, State: "missing"}
	}
	return s
}

func (f *Fake) checkUUID(s Snapshot, expectUUID string) error {
	if expectUUID == "" {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "expected uuid required before host mutate",
		}
	}
	if s.UUID == "" {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "domain uuid missing",
			Details: map[string]any{"expect": expectUUID},
		}
	}
	if s.UUID != expectUUID {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "uuid mismatch",
			Details: map[string]any{"expect": expectUUID, "actual": s.UUID},
		}
	}
	return nil
}

func (f *Fake) Inspect(name, expectUUID string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, "inspect")
	s := f.ensure(name)
	if err := f.checkUUID(s, expectUUID); err != nil {
		return s, err
	}
	if s.State == "missing" {
		return s, &policy.Error{Code: domain.CodeNotFound, Message: "domain missing"}
	}
	return s, nil
}

func (f *Fake) Stop(name, expectUUID string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, "stop")
	f.StopN++
	if f.FailAt == "stop" {
		return Snapshot{}, f.failErr("fake host stop failed")
	}
	s := f.ensure(name)
	if err := f.checkUUID(s, expectUUID); err != nil {
		return s, err
	}
	if s.State == "missing" {
		return s, &policy.Error{Code: domain.CodeNotFound, Message: "domain missing"}
	}
	if s.State == "running" {
		s.State = "stopping"
		f.Domains[name] = s
	}
	return s, nil
}

func (f *Fake) WaitShutoff(name, expectUUID string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, "wait_shutoff")
	s := f.ensure(name)
	if f.WaitShutoffFailRemaining > 0 {
		f.WaitShutoffFailRemaining--
		if err := f.checkUUID(s, expectUUID); err != nil {
			return s, err
		}
		return s, ShutoffWaitTimeout(name, expectUUID, s.State)
	}
	if f.FailAt == "wait_shutoff" {
		return s, f.failErr("fake host did not reach shutoff")
	}
	if err := f.checkUUID(s, expectUUID); err != nil {
		return s, err
	}
	if s.State == "missing" {
		return s, &policy.Error{Code: domain.CodeNotFound, Message: "domain missing"}
	}
	s.State = "shutoff"
	f.Domains[name] = s
	return s, nil
}

func (f *Fake) Start(name, expectUUID string) (Snapshot, error) {
	f.mu.Lock()
	f.Calls = append(f.Calls, "start")
	f.StartN++
	hold := f.StartHold
	entered := f.StartEntered
	if f.FailAt == "start" {
		f.mu.Unlock()
		return Snapshot{}, f.failErr("fake host start failed")
	}
	s := f.ensure(name)
	if err := f.checkUUID(s, expectUUID); err != nil {
		f.mu.Unlock()
		return s, err
	}
	if s.State == "missing" {
		f.mu.Unlock()
		return s, &policy.Error{Code: domain.CodeNotFound, Message: "domain missing"}
	}
	s.State = "starting"
	f.Domains[name] = s
	f.mu.Unlock()
	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if hold != nil {
		<-hold
	}
	return s, nil
}

func (f *Fake) WaitRunning(name, expectUUID string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, "wait_running")
	if f.FailAt == "wait_running" {
		return Snapshot{}, f.failErr("fake host did not reach running")
	}
	s := f.ensure(name)
	if err := f.checkUUID(s, expectUUID); err != nil {
		return s, err
	}
	if s.State == "missing" {
		return s, &policy.Error{Code: domain.CodeNotFound, Message: "domain missing"}
	}
	s.State = "running"
	f.Domains[name] = s
	return s, nil
}

func (f *Fake) Destroy(name, expectUUID string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, "destroy")
	if f.FailAt == "destroy" {
		return Snapshot{}, f.failErr("fake host destroy failed")
	}
	s := f.ensure(name)
	if err := f.checkUUID(s, expectUUID); err != nil {
		return s, err
	}
	if s.State == "missing" {
		return s, &policy.Error{Code: domain.CodeNotFound, Message: "domain missing"}
	}
	s.State = "shutoff"
	f.Domains[name] = s
	return s, nil
}

func (f *Fake) FindByUUID(uuid string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, "lookup_uuid")
	if f.FailAt == "lookup_uuid" {
		return Snapshot{}, f.failErr("fake lookup uuid failed")
	}
	for _, s := range f.Domains {
		if s.UUID == uuid {
			return s, nil
		}
	}
	return Snapshot{State: "missing", UUID: uuid}, &policy.Error{
		Code:    domain.CodeNotFound,
		Message: "domain missing",
		Details: map[string]any{"uuid": uuid, "signal": "NO_DOMAIN"},
	}
}

func (f *Fake) Undefine(name, expectUUID string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, "undefine")
	if f.FailAt == "undefine" {
		return Snapshot{}, f.failErr("fake host undefine failed")
	}
	s := f.ensure(name)
	if err := f.checkUUID(s, expectUUID); err != nil {
		return s, err
	}
	if s.State == "missing" {
		return Snapshot{Name: name, State: "missing", UUID: expectUUID}, nil
	}
	if s.State != "shutoff" {
		return s, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "refuse undefine unless domain shutoff",
			Details: map[string]any{"state": s.State},
		}
	}
	delete(f.Domains, name)
	return Snapshot{Name: name, State: "missing", UUID: expectUUID}, nil
}
