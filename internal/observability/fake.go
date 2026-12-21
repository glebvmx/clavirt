package observability

import (
	"context"
	"sync"
)

// FakeProvider is an offline test double with explicit programmed measures.
type FakeProvider struct {
	mu      sync.RWMutex
	bySLI   map[string]Measure
	alerts  []BudgetAlert
	lastQ   Query
}

// NewFake returns an empty fake (all measures → no_data until Set).
func NewFake() *FakeProvider {
	return &FakeProvider{bySLI: map[string]Measure{}}
}

func (f *FakeProvider) Set(sliID string, m Measure) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bySLI[sliID] = m
}

func (f *FakeProvider) SetAlerts(alerts []BudgetAlert) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alerts = append([]BudgetAlert(nil), alerts...)
}

func (f *FakeProvider) LastQuery() Query {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.lastQ
}

func (f *FakeProvider) Measure(_ context.Context, q Query) (Measure, error) {
	f.mu.Lock()
	f.lastQ = q
	m, ok := f.bySLI[q.SliID]
	f.mu.Unlock()
	if !ok {
		return Measure{Completeness: NoData}, nil
	}
	return m, nil
}

func (f *FakeProvider) BudgetAlerts(_ context.Context, q Query) ([]BudgetAlert, error) {
	f.mu.Lock()
	f.lastQ = q
	out := append([]BudgetAlert(nil), f.alerts...)
	f.mu.Unlock()
	if q.SliID != "" {
		filtered := out[:0]
		for _, a := range out {
			if a.SloID == q.SliID || a.SloID == "" {
				filtered = append(filtered, a)
			}
		}
		return filtered, nil
	}
	return out, nil
}
