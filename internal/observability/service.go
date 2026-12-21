package observability

import (
	"context"
	"fmt"
	"math"
)

// Catalog holds only explicitly configured SLI/SLO/SLA definitions.
// Empty SLA slice is honest (no default SLA/100%).
type Catalog struct {
	SLIs []SliDefinition
	SLOs []SloDefinition
	SLAs []SlaDefinition
}

// Service is the read-only O01 application surface over Catalog + Provider.
type Service struct {
	Catalog  Catalog
	Provider Provider
}

func (s *Service) provider() Provider {
	if s.Provider == nil {
		return NoDataProvider{}
	}
	return s.Provider
}

// ListSLIs returns configured SLI definitions only (never nil slice).
func (s *Service) ListSLIs() []SliDefinition {
	if s == nil {
		return []SliDefinition{}
	}
	out := make([]SliDefinition, len(s.Catalog.SLIs))
	copy(out, s.Catalog.SLIs)
	return out
}

// ListSLOs returns configured SLO targets only (empty until explicit opt-in).
func (s *Service) ListSLOs() []SloDefinition {
	if s == nil {
		return []SloDefinition{}
	}
	out := make([]SloDefinition, len(s.Catalog.SLOs))
	copy(out, s.Catalog.SLOs)
	return out
}

// ListSLAs returns configured SLA obligations only (empty until explicit opt-in).
func (s *Service) ListSLAs() []SlaDefinition {
	if s == nil {
		return []SlaDefinition{}
	}
	out := make([]SlaDefinition, len(s.Catalog.SLAs))
	copy(out, s.Catalog.SLAs)
	return out
}

func (s *Service) findSLI(id string) (SliDefinition, bool) {
	for _, d := range s.Catalog.SLIs {
		if d.SliID == id {
			return d, true
		}
	}
	return SliDefinition{}, false
}

func (s *Service) findSLO(id string) (SloDefinition, bool) {
	for _, d := range s.Catalog.SLOs {
		if d.SloID == id {
			return d, true
		}
	}
	return SloDefinition{}, false
}

func (s *Service) findSLA(id string) (SlaDefinition, bool) {
	for _, d := range s.Catalog.SLAs {
		if d.SlaID == id {
			return d, true
		}
	}
	return SlaDefinition{}, false
}

// GetSLI measures one configured SLI for a window.
func (s *Service) GetSLI(ctx context.Context, sliID, window, scopeType, scopeID, at string) (SliMeasureResponse, error) {
	def, ok := s.findSLI(sliID)
	if !ok {
		return SliMeasureResponse{}, fmt.Errorf("sli not found: %s", sliID)
	}
	if window == "" {
		window = "30d"
	}
	m, err := s.provider().Measure(ctx, Query{
		SliID: sliID, Window: window, ScopeType: scopeType, ScopeID: scopeID, At: at,
	})
	if err != nil {
		// Provider transport errors → explicit unknown (no invented green / no secret leak).
		m = Measure{Completeness: Unknown}
	}
	m = validateMeasureUnit(m, expectedUnit(def))
	return SliMeasureResponse{
		Observation: measurementObservation(m, scopeType, scopeID),
		SliID:       def.SliID, Kind: def.Kind, Window: window,
		MeasuredSLI: m.Measured, DataCompleteness: m.Completeness, Units: "ratio",
		ThresholdMs: def.ThresholdMs,
	}, nil
}

// SLOReport builds a contract report for a configured SLO.
func (s *Service) SLOReport(ctx context.Context, sloID, window, scopeType, scopeID, at string) (SloReport, error) {
	def, ok := s.findSLO(sloID)
	if !ok {
		return SloReport{}, fmt.Errorf("slo not found: %s", sloID)
	}
	if window == "" {
		window = def.Window
	}
	m, err := s.provider().Measure(ctx, Query{
		SliID: def.SliID, Window: window, ScopeType: scopeType, ScopeID: scopeID, At: at,
	})
	if err != nil {
		m = Measure{Completeness: Unknown}
	}
	m = validateMeasureUnit(m, expectedUnit(s.mustSLI(def.SliID)))
	report := BuildSloReport(
		def.SloID, def.SliID, def.Target, window,
		m.Measured, m.Completeness, def.Model, m.Eligible, m.Bad, "ratio",
	)
	report.Observation = measurementObservation(m, scopeType, scopeID)
	return report, nil
}

// SLACompliance evaluates a configured SLA only.
func (s *Service) SLACompliance(ctx context.Context, slaID, window, scopeType, scopeID, at string) (SlaComplianceResponse, error) {
	def, ok := s.findSLA(slaID)
	if !ok {
		return SlaComplianceResponse{}, fmt.Errorf("sla not found: %s", slaID)
	}
	slo, ok := s.findSLO(def.SloID)
	if !ok {
		resp := SlaCompliance(nil, def.Target, Unknown, false)
		resp.SlaID = def.SlaID
		return resp, nil
	}
	if window != "" && window != slo.Window {
		return SlaComplianceResponse{}, fmt.Errorf("SLA window must match configured SLO window")
	}
	window = slo.Window
	m, err := s.provider().Measure(ctx, Query{
		SliID: slo.SliID, Window: window, ScopeType: scopeType, ScopeID: scopeID, At: at,
	})
	if err != nil {
		m = Measure{Completeness: Unknown}
	}
	m = validateMeasureUnit(m, expectedUnit(s.mustSLI(slo.SliID)))
	resp := SlaCompliance(m.Measured, def.Target, m.Completeness, false)
	resp.SlaID = def.SlaID
	resp.SloID = slo.SloID
	resp.Window = window
	resp.Observation = measurementObservation(m, scopeType, scopeID)
	return resp, nil
}

// BudgetAlertHistory returns provider budget events (may be empty).
func (s *Service) BudgetAlertHistory(ctx context.Context, window, scopeType, scopeID, at string) ([]BudgetAlert, error) {
	alerts, err := s.provider().BudgetAlerts(ctx, Query{Window: window, ScopeType: scopeType, ScopeID: scopeID, At: at})
	if err != nil {
		return nil, fmt.Errorf("observability history unavailable")
	}
	return alerts, nil
}

func (s *Service) mustSLI(id string) SliDefinition { def, _ := s.findSLI(id); return def }
func expectedUnit(d SliDefinition) EligibleUnit {
	if d.Kind == KindTimeBased {
		return UnitSeconds
	}
	return UnitRequests
}
func validateMeasureUnit(m Measure, unit EligibleUnit) Measure {
	// Legacy injected providers may have no unit metadata. A declared unit must
	// match the configured quantity; seconds cannot become request budgets.
	switch m.Completeness {
	case Complete, Partial, Stale, NoData, Unknown:
	default:
		m.Completeness = Unknown
	}
	if m.Measured != nil && (!isFinite(*m.Measured) || *m.Measured < 0 || *m.Measured > 1) {
		m.Completeness = Unknown
	}
	if (m.Eligible != nil && (!isFinite(*m.Eligible) || *m.Eligible < 0)) || (m.Bad != nil && (!isFinite(*m.Bad) || *m.Bad < 0)) {
		m.Completeness = Unknown
		m.Eligible = nil
		m.Bad = nil
	}
	if m.Unit != "" && m.Unit != unit {
		m.Measured = nil
		m.Completeness = Unknown
		m.Bad = nil
	}
	if m.Completeness == Complete && (m.Eligible != nil || m.Bad != nil) {
		if m.Eligible == nil || m.Bad == nil || *m.Bad > *m.Eligible {
			m.Completeness = Unknown
		} else if *m.Eligible == 0 {
			m.Completeness = NoData
		} else if m.Measured == nil || math.Abs(((*m.Eligible-*m.Bad)/(*m.Eligible))-*m.Measured) > 1e-12 {
			m.Completeness = Unknown
		}
	}
	if m.Completeness == NoData || m.Completeness == Unknown {
		m.Measured = nil
	}
	return m
}
