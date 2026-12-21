package metrics

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// DefaultHostObserveBudget caps one background RO observe pass (wall clock).
// Inspect itself is not cancellable; budget decides whether a finished pass may
// publish valid=1 and whether another Inspect may be started.
const DefaultHostObserveBudget = 2 * time.Second

// DefaultHostObserveFresh is the max age of a cached host snap to emit as valid.
// Must cover the Prometheus scrape interval (shared stack uses 15s) plus margin:
// observe is async and kick+read happen on the same scrape, so the next scrape
// must still see a fresh snap. 5s left production scrapes permanently invalid.
const DefaultHostObserveFresh = 30 * time.Second

type hostObserveSnap struct {
	byState map[string]int
	valid   bool
	at      time.Time
}

// hostObserver is a single-flight RO cache: at most one unfinished Inspect, scrapes never wait.
type hostObserver struct {
	mu       sync.Mutex
	snap     hostObserveSnap
	inflight bool
	calls    atomic.Uint64 // Inspect invocations started (test/observability)
}

func (o *hostObserver) invalidate() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.snap = hostObserveSnap{}
}

func (o *hostObserver) debug() (valid, inflight bool, calls uint64, age time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	valid = o.snap.valid
	inflight = o.inflight
	calls = o.calls.Load()
	if !o.snap.at.IsZero() {
		age = time.Since(o.snap.at)
	}
	return
}

func (o *hostObserver) read(freshFor time.Duration) (by map[string]int, valid bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.snap.valid {
		return nil, false
	}
	if freshFor > 0 && time.Since(o.snap.at) > freshFor {
		return nil, false
	}
	out := make(map[string]int, len(o.snap.byState))
	for k, v := range o.snap.byState {
		out[k] = v
	}
	return out, true
}

func (o *hostObserver) publish(by map[string]int, valid bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !valid {
		o.snap = hostObserveSnap{}
		return
	}
	cp := make(map[string]int, len(by))
	for k, v := range by {
		cp[k] = v
	}
	o.snap = hostObserveSnap{byState: cp, valid: true, at: time.Now()}
}

func (reg *Registry) hostBudget() time.Duration {
	if reg.ScrapeTimeout > 0 {
		return reg.ScrapeTimeout
	}
	if reg.ScrapeTimeout < 0 {
		return DefaultHostObserveBudget
	}
	return DefaultHostObserveBudget
}

func (reg *Registry) hostFreshness() time.Duration {
	if reg.HostFreshness > 0 {
		return reg.HostFreshness
	}
	return DefaultHostObserveFresh
}

// kickHostObserve starts at most one background pass. Never blocks the caller on Inspect.
func (reg *Registry) kickHostObserve(vms []domain.VmRecord) {
	if reg == nil || reg.Host == nil {
		return
	}
	reg.hostObs.mu.Lock()
	if reg.hostObs.inflight {
		reg.hostObs.mu.Unlock()
		return
	}
	reg.hostObs.inflight = true
	reg.hostObs.mu.Unlock()

	hostRT := reg.Host
	budget := reg.hostBudget()
	// Copy VM identity fields only (no secrets beyond uuid already in journal).
	type item struct{ name, uuid string }
	items := make([]item, 0, len(vms))
	for _, vm := range vms {
		name := vm.LibvirtName
		if name == "" {
			name = vm.Name
		}
		items = append(items, item{name: name, uuid: vm.LibvirtUUID})
	}

	go func() {
		defer func() {
			reg.hostObs.mu.Lock()
			reg.hostObs.inflight = false
			reg.hostObs.mu.Unlock()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()

		by := map[string]int{"running": 0, "shutoff": 0, "missing": 0, "other": 0, "observe_error": 0}
		ok := true
		for _, it := range items {
			if ctx.Err() != nil {
				ok = false
				break
			}
			if it.name == "" {
				ok = false
				break
			}
			// Do not start Inspect when budget already exhausted (incl. last VM).
			if deadline, has := ctx.Deadline(); has && !time.Now().Before(deadline) {
				ok = false
				break
			}
			reg.hostObs.calls.Add(1)
			snap, ierr := hostRT.Inspect(it.name, it.uuid)
			// Hung/slow Inspect that returns after deadline must not publish green.
			if ctx.Err() != nil {
				ok = false
				break
			}
			if ierr != nil {
				if isNotFound(ierr) {
					by["missing"]++
					continue
				}
				ok = false
				break
			}
			switch snap.State {
			case "running", "shutoff", "missing":
				by[snap.State]++
			default:
				by["other"]++
			}
		}
		reg.hostObs.publish(by, ok)
	}()
}

// HostObserveDebug exposes cache/flight counters for tests.
func (reg *Registry) HostObserveDebug() (valid, inflight bool, calls uint64, age time.Duration) {
	return reg.hostObs.debug()
}
