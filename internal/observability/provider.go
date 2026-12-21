package observability

import "context"

// Query is a bounded measure request. Providers must not invent SLI=1.0.
type Query struct {
	SliID     string
	Window    string
	ScopeType string
	ScopeID   string
	At        string // optional RFC3339 instant
}

// Provider is the bounded metrics source for O01 read-only surfaces.
// Implementations: Fake (tests), PromAdapter (allowlisted queries only).
type Provider interface {
	Measure(ctx context.Context, q Query) (Measure, error)
	BudgetAlerts(ctx context.Context, q Query) ([]BudgetAlert, error)
}

// NoDataProvider always returns explicit no_data (safe default when unwired).
type NoDataProvider struct{}

func (NoDataProvider) Measure(context.Context, Query) (Measure, error) {
	return Measure{Measured: nil, Completeness: NoData}, nil
}

func (NoDataProvider) BudgetAlerts(context.Context, Query) ([]BudgetAlert, error) {
	return []BudgetAlert{}, nil
}
