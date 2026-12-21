// Package observability is the product SoT for O01 SLI/SLO/SLA calculations and
// read-only query surfaces. Python tools/lib/clavirt_sli_slo.py is oracle/fixtures only.
package observability

import (
	"encoding/json"
	"fmt"
	"math"
	"time"
)

// Completeness of the observation feeding an SLO/SLA judgment.
type Completeness string

const (
	Complete Completeness = "complete"
	Partial  Completeness = "partial"
	Stale    Completeness = "stale"
	NoData   Completeness = "no_data"
	Unknown  Completeness = "unknown"
)

// BudgetModel discriminates request- vs time-based error budgets.
type BudgetModel string

const (
	RequestBased BudgetModel = "request_based"
	TimeBased    BudgetModel = "time_based"
)

// EligibleUnit is the denominator unit for an error budget.
type EligibleUnit string

const (
	UnitRequests EligibleUnit = "requests"
	UnitSeconds  EligibleUnit = "seconds"
)

// ErrorBudget uses explicit request/time denominators (contract v0.1).
type ErrorBudget struct {
	Model                BudgetModel  `json:"model"`
	Eligible             float64      `json:"eligible"`
	EligibleUnit         EligibleUnit `json:"eligible_unit"`
	AllowedBad           float64      `json:"allowed_bad"`
	Bad                  float64      `json:"bad"`
	ConsumedBudgetRatio  float64      `json:"consumed_budget_ratio"`
	RemainingBudgetRatio float64      `json:"remaining_budget_ratio"`
}

// SloReport is the normative SLO report schema.
type SloReport struct {
	Observation      *Observation `json:"observation,omitempty"`
	SloID            string       `json:"slo_id"`
	SliID            string       `json:"sli_id"`
	Target           *float64     `json:"target"`
	Window           string       `json:"window"`
	MeasuredSLI      *float64     `json:"measured_sli"`
	ObjectiveMet     *bool        `json:"objective_met"`
	ErrorBudget      *ErrorBudget `json:"error_budget"`
	Units            string       `json:"units"`
	DataCompleteness Completeness `json:"data_completeness"`
}

// SliDefinition is a metric shape. SLO/SLA numeric targets live elsewhere.
// For KindLatencyWithinThreshold, ThresholdMs is required (milliseconds).
type SliDefinition struct {
	SliID       string   `json:"sli_id"`
	Kind        string   `json:"kind"`
	Description string   `json:"description,omitempty"`
	ThresholdMs *float64 `json:"threshold_ms,omitempty"`
}

// SloDefinition is a configured SLO target (never invent 100%/default SLA).
type SloDefinition struct {
	SloID  string      `json:"slo_id"`
	SliID  string      `json:"sli_id"`
	Target float64     `json:"target"`
	Window string      `json:"window"`
	Model  BudgetModel `json:"model"`
}

// SlaDefinition is a configured SLA obligation; empty catalog ⇒ empty list.
type SlaDefinition struct {
	SlaID  string  `json:"sla_id"`
	SloID  string  `json:"slo_id"`
	Target float64 `json:"target"`
}

// Measure is a provider observation for one SLI/window.
type Measure struct {
	Unit                    EligibleUnit
	ObservedAt, EvaluatedAt time.Time
	StaleAfter              time.Duration
	FreshnessBasis          string
	Measured                *float64
	Completeness            Completeness
	Eligible                *float64 // optional; for budget when complete
	Bad                     *float64
}

// SliMeasureResponse is GET /v1/observability/sli/{id}.
type SliMeasureResponse struct {
	Observation      *Observation `json:"observation,omitempty"`
	SliID            string       `json:"sli_id"`
	Kind             string       `json:"kind"`
	Window           string       `json:"window"`
	MeasuredSLI      *float64     `json:"measured_sli"`
	DataCompleteness Completeness `json:"data_completeness"`
	Units            string       `json:"units"`
	ThresholdMs      *float64     `json:"threshold_ms,omitempty"`
}

// SlaComplianceResponse is GET /v1/observability/sla/{id}/compliance.
type SlaComplianceResponse struct {
	Observation       *Observation `json:"observation,omitempty"`
	SloID             string       `json:"slo_id,omitempty"`
	Window            string       `json:"window,omitempty"`
	SlaID             string       `json:"sla_id"`
	Compliant         *bool        `json:"compliant"`
	SlaTarget         *float64     `json:"sla_target"`
	Measured          *float64     `json:"measured"`
	DataCompleteness  Completeness `json:"data_completeness"`
	ExclusionsApplied bool         `json:"exclusions_applied"`
}

// BudgetAlert is a historical budget event (no secrets).
type BudgetAlert struct {
	SloID            string       `json:"slo_id"`
	Kind             string       `json:"kind"` // burn|exhaust|no_data
	At               string       `json:"at,omitempty"`
	BurnRate         *float64     `json:"burn_rate,omitempty"`
	DataCompleteness Completeness `json:"data_completeness"`
}

// jsonSafeFloat rejects Inf/NaN before HTTP JSON encoding.
func jsonSafeFloat(x float64) (float64, error) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return 0, fmt.Errorf("non-finite float forbidden in JSON contract")
	}
	return x, nil
}

// MarshalJSON ensures ErrorBudget never emits Inf/NaN.
func (e ErrorBudget) MarshalJSON() ([]byte, error) {
	eligible, err := jsonSafeFloat(e.Eligible)
	if err != nil {
		return nil, err
	}
	allowed, err := jsonSafeFloat(e.AllowedBad)
	if err != nil {
		return nil, err
	}
	bad, err := jsonSafeFloat(e.Bad)
	if err != nil {
		return nil, err
	}
	consumed, err := jsonSafeFloat(e.ConsumedBudgetRatio)
	if err != nil {
		return nil, err
	}
	remaining, err := jsonSafeFloat(e.RemainingBudgetRatio)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Model                BudgetModel  `json:"model"`
		Eligible             float64      `json:"eligible"`
		EligibleUnit         EligibleUnit `json:"eligible_unit"`
		AllowedBad           float64      `json:"allowed_bad"`
		Bad                  float64      `json:"bad"`
		ConsumedBudgetRatio  float64      `json:"consumed_budget_ratio"`
		RemainingBudgetRatio float64      `json:"remaining_budget_ratio"`
	}{
		Model: e.Model, Eligible: eligible, EligibleUnit: e.EligibleUnit,
		AllowedBad: allowed, Bad: bad,
		ConsumedBudgetRatio: consumed, RemainingBudgetRatio: remaining,
	})
}

// Observation exposes the actual denominator and freshness evidence. Missing
// provider metadata remains null; sample freshness is not full-window coverage.
type Observation struct {
	Eligible          *float64     `json:"eligible"`
	EligibleUnit      EligibleUnit `json:"eligible_unit,omitempty"`
	ObservedAt        *time.Time   `json:"observed_at"`
	EvaluatedAt       *time.Time   `json:"evaluated_at"`
	StaleAfterSeconds *float64     `json:"stale_after_seconds"`
	FreshnessBasis    string       `json:"freshness_basis,omitempty"`
	ScopeType         string       `json:"scope_type,omitempty"`
	ScopeID           string       `json:"scope_id,omitempty"`
}

func measurementObservation(m Measure, scopeType, scopeID string) *Observation {
	out := &Observation{EligibleUnit: m.Unit, ScopeType: scopeType, ScopeID: scopeID, FreshnessBasis: m.FreshnessBasis}
	if m.Eligible != nil && isFinite(*m.Eligible) && *m.Eligible >= 0 {
		v := *m.Eligible
		out.Eligible = &v
	}
	if !m.ObservedAt.IsZero() {
		v := m.ObservedAt.UTC()
		out.ObservedAt = &v
	}
	if !m.EvaluatedAt.IsZero() {
		v := m.EvaluatedAt.UTC()
		out.EvaluatedAt = &v
	}
	if m.StaleAfter > 0 {
		v := m.StaleAfter.Seconds()
		out.StaleAfterSeconds = &v
	}
	return out
}
