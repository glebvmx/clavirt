package observability

import (
	"context"
	"strings"
	"time"
)

// PromAdapter (O01) is an offline/bounded adapter over InstantQuerier.
// MR281 StaticQuerier path is offline-only. Live Prometheus HTTP lives in
// HTTPPromClient — still not production-wired by default.
//
// Rules:
//   - allowlisted query IDs only (no free-form PromQL from HTTP clients)
//   - window/scope/at validated; unknown scope / unsupported window fail-closed
//   - querier returns counts (good/total), not a precomputed ratio alone
//   - never invent SLI=1.0; never log URLs/secrets here

// InstantQuery is the typed request passed to InstantQuerier (after validation).
type InstantQuery struct {
	QueryID   string
	Window    string
	ScopeType string
	ScopeID   string
	At        time.Time // zero ⇒ querier default (usually now)
}

// InstantResult carries numerator/denominator for budget-capable measures.
type InstantResult struct {
	Good           float64 // success / healthy
	Total          float64 // eligible requests or seconds
	Unit           EligibleUnit
	EvaluatedAt    time.Time
	StaleAfter     time.Duration
	FreshnessBasis string
	ObservedAt     time.Time
	Completeness   Completeness
}

// InstantQuerier returns count pairs for a validated InstantQuery.
type InstantQuerier interface {
	QueryInstant(ctx context.Context, q InstantQuery) (InstantResult, error)
}

// PromAdapterConfig bounds what Measure may ask of the querier.
type PromAdapterConfig struct {
	Timeout        time.Duration
	Allowlist      map[string]string // sli_id → query_id
	AllowedWindows map[string]struct{}
	AllowedScopes  map[string]struct{} // "scope_type:scope_id"
	AllowGlobal    bool                // empty scope only if true
}

// PromAdapter maps SLI → allowlisted query_id and builds Measure from counts.
type PromAdapter struct {
	Querier InstantQuerier
	Cfg     PromAdapterConfig
}

// NewPromAdapter builds a scoped adapter. Empty allowlist ⇒ always no_data.
func NewPromAdapter(q InstantQuerier, allowlist map[string]string, timeout time.Duration) *PromAdapter {
	return NewPromAdapterCfg(q, PromAdapterConfig{
		Timeout:     timeout,
		Allowlist:   allowlist,
		AllowGlobal: true, // backward-compatible for offline StaticQuerier tests
		AllowedWindows: map[string]struct{}{
			"5m": {}, "1h": {}, "24h": {}, "7d": {}, "30d": {},
		},
	})
}

// NewPromAdapterCfg is the explicit constructor (prefer for live/scoped use).
func NewPromAdapterCfg(q InstantQuerier, cfg PromAdapterConfig) *PromAdapter {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.AllowedWindows == nil {
		cfg.AllowedWindows = defaultAllowedWindows
	}
	cp := make(map[string]string, len(cfg.Allowlist))
	for k, v := range cfg.Allowlist {
		cp[k] = v
	}
	cfg.Allowlist = cp
	if cfg.AllowedScopes != nil {
		sc := make(map[string]struct{}, len(cfg.AllowedScopes))
		for k := range cfg.AllowedScopes {
			sc[k] = struct{}{}
		}
		cfg.AllowedScopes = sc
	}
	return &PromAdapter{Querier: q, Cfg: cfg}
}

func (p *PromAdapter) Measure(ctx context.Context, q Query) (Measure, error) {
	queryID, ok := p.Cfg.Allowlist[q.SliID]
	if !ok || queryID == "" {
		return Measure{Completeness: NoData}, nil
	}
	if p.Querier == nil {
		return Measure{Completeness: NoData}, nil
	}
	window := strings.TrimSpace(q.Window)
	if window == "" {
		window = "30d"
	}
	vq := Query{
		SliID: q.SliID, Window: window,
		ScopeType: q.ScopeType, ScopeID: q.ScopeID, At: q.At,
	}
	if err := ValidateMeasureQuery(vq, p.Cfg.AllowedWindows, p.Cfg.AllowGlobal, p.Cfg.AllowedScopes); err != nil {
		return Measure{Completeness: Unknown}, nil
	}
	at, err := ParseAt(q.At)
	if err != nil {
		return Measure{Completeness: Unknown}, nil
	}
	cctx, cancel := context.WithTimeout(ctx, p.Cfg.Timeout)
	defer cancel()
	res, err := p.Querier.QueryInstant(cctx, InstantQuery{
		QueryID: queryID, Window: window,
		ScopeType: strings.TrimSpace(q.ScopeType), ScopeID: strings.TrimSpace(q.ScopeID),
		At: at,
	})
	if err != nil {
		return Measure{Completeness: Unknown}, nil
	}
	return measureFromInstant(res)
}

func measureFromInstant(res InstantResult) (Measure, error) {
	comp := res.Completeness
	if comp == "" {
		comp = Complete
	}
	metadata := Measure{Completeness: comp, Unit: res.Unit, ObservedAt: res.ObservedAt, EvaluatedAt: res.EvaluatedAt, StaleAfter: res.StaleAfter, FreshnessBasis: res.FreshnessBasis}
	if comp == NoData || comp == Unknown {
		return metadata, nil
	}
	if comp != Complete && comp != Stale && comp != Partial {
		return Measure{Completeness: Unknown}, nil
	}
	if res.Unit != UnitRequests && res.Unit != UnitSeconds {
		return Measure{Completeness: Unknown}, nil
	}
	if !isFinite(res.Good) || !isFinite(res.Total) {
		return Measure{Completeness: Unknown}, nil
	}
	if res.Total < 0 || res.Good < 0 || res.Good > res.Total {
		return Measure{Completeness: Unknown}, nil
	}
	if res.Total == 0 {
		return Measure{Completeness: NoData}, nil
	}
	ratio := res.Good / res.Total
	if !isFinite(ratio) || ratio < 0 || ratio > 1 {
		return Measure{Completeness: Unknown}, nil
	}
	bad := res.Total - res.Good
	total := res.Total
	m := Measure{
		Unit: res.Unit, ObservedAt: res.ObservedAt, EvaluatedAt: res.EvaluatedAt, StaleAfter: res.StaleAfter, FreshnessBasis: res.FreshnessBasis,
		Measured:     &ratio,
		Completeness: comp,
		Eligible:     &total,
		Bad:          &bad,
	}
	return m, nil
}

func (p *PromAdapter) BudgetAlerts(context.Context, Query) ([]BudgetAlert, error) {
	return []BudgetAlert{}, nil
}

// StaticQuerier is an offline InstantQuerier keyed by query_id+window+scope.
type StaticQuerier struct {
	// Key format: queryID|window|scopeType|scopeID (empty scope → "global")
	ByKey map[string]StaticRow
	// ByID is a legacy fallback when ByKey miss (window/scope ignored) — prefer ByKey.
	ByID map[string]StaticRow
}

// StaticRow is one programmed InstantResult (or Err).
type StaticRow struct {
	Good, Total float64
	Unit        EligibleUnit
	Comp        Completeness
	ObservedAt  time.Time
	Err         error
	// Value is legacy ratio-only; if Total==0 && Value set via Ratio helper fields:
	Ratio float64 // if >0 and Total==0, synthesize Total=1000 Good=Ratio*1000 for tests
}

func staticKey(q InstantQuery) string {
	st, sid := q.ScopeType, q.ScopeID
	if st == "" && sid == "" {
		return q.QueryID + "|" + q.Window + "|global"
	}
	return q.QueryID + "|" + q.Window + "|" + st + "|" + sid
}

func (s StaticQuerier) QueryInstant(_ context.Context, q InstantQuery) (InstantResult, error) {
	if s.ByKey != nil {
		if row, ok := s.ByKey[staticKey(q)]; ok {
			return row.toResult()
		}
	}
	if s.ByID != nil {
		if row, ok := s.ByID[q.QueryID]; ok {
			return row.toResult()
		}
	}
	return InstantResult{Completeness: NoData}, nil
}

func (r StaticRow) toResult() (InstantResult, error) {
	if r.Err != nil {
		return InstantResult{}, r.Err
	}
	unit := r.Unit
	if unit == "" {
		unit = UnitRequests
	}
	comp := r.Comp
	if comp == "" {
		comp = Complete
	}
	good, total := r.Good, r.Total
	if total == 0 && r.Ratio > 0 {
		total = 1000
		good = r.Ratio * total
	}
	return InstantResult{
		Good: good, Total: total, Unit: unit,
		ObservedAt: r.ObservedAt, Completeness: comp,
	}, nil
}
