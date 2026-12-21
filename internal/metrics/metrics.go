// Package metrics exposes bounded CLAVIRT runbook gauges/counters on /metrics.
// Labels are closed enums only — never vm_id/uuid/token/path secrets.
//
// Honesty: on read failure a metric family is omitted (not fabricated zero) and its
// *_valid gauge is 0. Alerts must treat valid==0 as unknown, not green.
//
// Host RO observe uses a single-flight background worker + cache: scrapes never wait
// on Inspect (Inspect is not context-cancellable). At most one unfinished Inspect;
// overdue/failed passes publish invalid/stale (omit gauges).
package metrics

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// DefaultScrapeBudget bounds the HTTP /metrics handler when the request has no deadline.
// Journal reads are synchronous and cheap; host Inspect is never awaited on this path.
const DefaultScrapeBudget = 2 * time.Second

// HTTPStats counts accepted HTTP responses (not executor terminal outcomes).
type HTTPStats struct {
	c2xx atomic.Uint64
	c4xx atomic.Uint64
	c5xx atomic.Uint64
}

func (h *HTTPStats) Observe(code int) {
	switch {
	case code >= 200 && code < 300:
		h.c2xx.Add(1)
	case code >= 400 && code < 500:
		h.c4xx.Add(1)
	case code >= 500:
		h.c5xx.Add(1)
	}
}

// ReconcileStats tracks reconcile invocations (API-triggered).
type ReconcileStats struct {
	mu          sync.Mutex
	ok          uint64
	err         uint64
	lastOKUnix  float64
	lastErrUnix float64
}

func (r *ReconcileStats) ObserveOK() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ok++
	r.lastOKUnix = float64(time.Now().Unix())
}

func (r *ReconcileStats) ObserveErr() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err++
	r.lastErrUnix = float64(time.Now().Unix())
}

// Registry holds process-local counters + optional store/host for scrape snapshot.
type Registry struct {
	HTTP      HTTPStats
	Reconcile ReconcileStats
	Store     *store.Store
	Host      host.Runtime // optional RO Observe via Inspect
	// ScrapeTimeout bounds /metrics handler when request has no deadline, and the
	// background host-observe pass budget (see DefaultHostObserveBudget).
	ScrapeTimeout time.Duration
	// HostFreshness max age of cached host snap emitted as valid (0 → default).
	HostFreshness time.Duration

	hostObs hostObserver
}

// Handler serves Prometheus text exposition.
func (reg *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(405)
			return
		}
		ctx := r.Context()
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			budget := reg.ScrapeTimeout
			if budget == 0 {
				budget = DefaultScrapeBudget
			}
			if budget > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, budget)
				defer cancel()
			}
		}
		body, _ := reg.Render(ctx)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(body))
	})
}

// Render builds the exposition. ok=false when any journal/host family is invalid.
// Host gauges come from the single-flight cache; this call never blocks on Inspect.
func (reg *Registry) Render(ctx context.Context) (string, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	// New policy aggregate honors ctx; older families retain existing behavior.
	var b strings.Builder
	ok := true
	now := float64(time.Now().Unix())

	writeHelp := func(name, typ, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	writeValid := func(name, help string, valid bool) {
		writeHelp(name, "gauge", help)
		v := 0.0
		if valid {
			v = 1
		}
		fmt.Fprintf(&b, "%s %g\n", name, v)
	}

	writeHelp("clavirt_http_requests_total", "counter", "Accepted HTTP responses by class (not executor completion)")
	fmt.Fprintf(&b, "clavirt_http_requests_total{code_class=\"2xx\"} %d\n", reg.HTTP.c2xx.Load())
	fmt.Fprintf(&b, "clavirt_http_requests_total{code_class=\"4xx\"} %d\n", reg.HTTP.c4xx.Load())
	fmt.Fprintf(&b, "clavirt_http_requests_total{code_class=\"5xx\"} %d\n", reg.HTTP.c5xx.Load())

	reg.Reconcile.mu.Lock()
	rok, rerr, lok, lerr := reg.Reconcile.ok, reg.Reconcile.err, reg.Reconcile.lastOKUnix, reg.Reconcile.lastErrUnix
	reg.Reconcile.mu.Unlock()
	writeHelp("clavirt_reconcile_runs_total", "counter", "Reconcile invocations via control plane")
	fmt.Fprintf(&b, "clavirt_reconcile_runs_total{result=\"ok\"} %d\n", rok)
	fmt.Fprintf(&b, "clavirt_reconcile_runs_total{result=\"error\"} %d\n", rerr)
	writeHelp("clavirt_reconcile_last_success_timestamp_seconds", "gauge", "Unix time of last successful reconcile; 0 if never")
	fmt.Fprintf(&b, "clavirt_reconcile_last_success_timestamp_seconds %g\n", lok)
	writeHelp("clavirt_reconcile_last_error_timestamp_seconds", "gauge", "Unix time of last reconcile error; 0 if never")
	fmt.Fprintf(&b, "clavirt_reconcile_last_error_timestamp_seconds %g\n", lerr)

	opsValid, fencedValid, managedValid := false, false, false
	policyValid := false
	hostValid := false

	if reg.Store != nil {
		byStatus, err := reg.Store.CountOperationsByStatus()
		opsValid = err == nil
		writeValid("clavirt_ops_journal_valid", "1 if ops-by-status gauges are a complete store snapshot; 0 = unknown (gauges omitted)", opsValid)
		if opsValid {
			writeHelp("clavirt_ops_journal_total", "gauge", "Journal operations by status (terminal vs in-flight; not HTTP accepts)")
			for _, st := range []domain.OpStatus{
				domain.OpPending, domain.OpRunning, domain.OpSucceeded, domain.OpFailed, domain.OpBlocked, domain.OpResolved,
			} {
				fmt.Fprintf(&b, "clavirt_ops_journal_total{status=%q} %d\n", st, byStatus[st])
			}
		} else {
			ok = false
		}

		policyJournal, policyErr := reg.Store.BackupPolicyMetrics(ctx)
		policyValid = policyErr == nil
		writeValid("clavirt_policy_journal_valid", "1 if policy metadata aggregates are a complete journal snapshot; 0 = unknown (values omitted)", policyValid)
		if policyValid {
			writeHelp("clavirt_policy_journal_slots", "gauge", "Policy metadata operations by durable status; not backup protection or RPO")
			for _, st := range []domain.OpStatus{domain.OpPending, domain.OpRunning, domain.OpSucceeded, domain.OpFailed, domain.OpBlocked, domain.OpResolved} {
				fmt.Fprintf(&b, "clavirt_policy_journal_slots{status=%q} %d\n", st, policyJournal.ByStatus[st])
			}
			writeHelp("clavirt_policy_unresolved_oldest_created_timestamp_seconds", "gauge", "Oldest pending/running/blocked policy metadata creation time; 0 if none; not VM/CP backup age")
			fmt.Fprintf(&b, "clavirt_policy_unresolved_oldest_created_timestamp_seconds %g\n", policyJournal.OldestUnresolvedCreatedAt)
		} else {
			ok = false
		}

		fenced, err := reg.Store.CountFencedVMs()
		fencedValid = err == nil
		writeValid("clavirt_vms_fenced_valid", "1 if fenced gauge is a complete store snapshot; 0 = unknown (gauge omitted)", fencedValid)
		if fencedValid {
			writeHelp("clavirt_vms_fenced", "gauge", "Managed VMs with durable fencing_op_id")
			fmt.Fprintf(&b, "clavirt_vms_fenced %d\n", fenced)
		} else {
			ok = false
		}

		byState, err := reg.Store.CountVMsByState()
		managedValid = err == nil
		writeValid("clavirt_managed_vms_valid", "1 if managed-VM-by-state gauges are a complete store snapshot; 0 = unknown (gauges omitted)", managedValid)
		if managedValid {
			writeHelp("clavirt_managed_vms", "gauge", "Managed VMs by journal state")
			for _, st := range []domain.VmState{
				domain.VmActive, domain.VmStopped, domain.VmQuarantined, domain.VmDestroyed,
			} {
				fmt.Fprintf(&b, "clavirt_managed_vms{state=%q} %d\n", st, byState[st])
			}
		} else {
			ok = false
		}

		// RO host observation: kick single-flight worker; emit only fresh cached snap.
		var hostBy map[string]int
		if reg.Host == nil {
			reg.hostObs.invalidate()
			hostValid = false
		} else {
			vms, lerr := reg.Store.ListVMs()
			if lerr != nil {
				reg.hostObs.invalidate()
				hostValid = false
			} else {
				reg.kickHostObserve(vms)
				hostBy, hostValid = reg.hostObs.read(reg.hostFreshness())
			}
		}
		writeValid("clavirt_host_collection_valid", "1 if host domain observe gauges are a fresh complete RO pass; 0 = nil host / inflight-or-stale / failure (gauges omitted)", hostValid)
		if hostValid {
			writeHelp("clavirt_host_domains_observed", "gauge", "RO Inspect of managed VMs by host state (no UUID labels)")
			for _, st := range []string{"running", "shutoff", "missing", "other", "observe_error"} {
				fmt.Fprintf(&b, "clavirt_host_domains_observed{state=%q} %d\n", st, hostBy[st])
			}
		} else {
			ok = false
		}
	} else {
		ok = false
		reg.hostObs.invalidate()
		writeValid("clavirt_ops_journal_valid", "1 if ops-by-status gauges are a complete store snapshot; 0 = unknown (gauges omitted)", false)
		writeValid("clavirt_vms_fenced_valid", "1 if fenced gauge is a complete store snapshot; 0 = unknown (gauge omitted)", false)
		writeValid("clavirt_managed_vms_valid", "1 if managed-VM-by-state gauges are a complete store snapshot; 0 = unknown (gauges omitted)", false)
		writeValid("clavirt_host_collection_valid", "1 if host domain observe gauges are a fresh complete RO pass; 0 = nil host / inflight-or-stale / failure (gauges omitted)", false)
		writeValid("clavirt_policy_journal_valid", "1 if policy metadata aggregates are a complete journal snapshot; 0 = unknown (values omitted)", false)
	}

	journalOK := opsValid && fencedValid && managedValid && policyValid
	writeHelp("clavirt_metrics_collection_success", "gauge", "1 iff all journal Count* families are valid (not host); 0 = journal unknown")
	collectOK := 0.0
	if journalOK {
		collectOK = 1
	}
	fmt.Fprintf(&b, "clavirt_metrics_collection_success %g\n", collectOK)
	writeHelp("clavirt_metrics_collected_timestamp_seconds", "gauge", "Unix time of this metrics scrape render")
	fmt.Fprintf(&b, "clavirt_metrics_collected_timestamp_seconds %g\n", now)
	writeHelp("clavirt_up", "gauge", "Process is serving metrics")
	fmt.Fprintf(&b, "clavirt_up 1\n")

	return b.String(), ok
}

func isNotFound(err error) bool {
	var pe *policy.Error
	if errors.As(err, &pe) {
		return pe.Code == domain.CodeNotFound
	}
	return false
}
