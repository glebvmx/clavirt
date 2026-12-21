package observability

import (
	"fmt"
	"strings"
)

// Known SLI kinds (measurement shapes). Not SLO/SLA targets.
const (
	KindRequestBased           = "request_based"
	KindTimeBased              = "time_based"
	KindAsyncOperationResult   = "async_operation_result"
	KindLatencyWithinThreshold = "latency_within_threshold" // share of requests ≤ ThresholdMs
)

// BuiltinSLIDefinitions are optional metric shapes with no SLO/SLA targets.
// Latency-within-threshold is omitted until an explicit ThresholdMs is configured.
func BuiltinSLIDefinitions() []SliDefinition {
	return []SliDefinition{
		{SliID: "api.request.success_ratio", Kind: KindRequestBased, Description: "Non-5xx / all API requests"},
		{SliID: "api.availability", Kind: KindTimeBased, Description: "Healthy / eligible duration"},
		{SliID: "ops.async_success_ratio", Kind: KindAsyncOperationResult, Description: "Terminal success / eligible async ops"},
	}
}

// EmptyTargetCatalog is the daemon-safe catalog: optional SLI shapes, zero SLO/SLA obligations.
func EmptyTargetCatalog() Catalog {
	return Catalog{SLIs: BuiltinSLIDefinitions(), SLOs: nil, SLAs: nil}
}

// DefaultService is what daemons wire: SLI shapes only + NoDataProvider.
// Never invents SLO/SLA numeric targets (including 0.999/0.99/100%).
func DefaultService() *Service {
	return &Service{Catalog: EmptyTargetCatalog(), Provider: NoDataProvider{}}
}

// NewService validates an explicit opt-in catalog and returns a Service.
func NewService(cat Catalog, p Provider) (*Service, error) {
	if err := ValidateCatalog(cat); err != nil {
		return nil, err
	}
	if p == nil {
		p = NoDataProvider{}
	}
	return &Service{Catalog: cat, Provider: p}, nil
}

// ValidateCatalog enforces contract rules for opt-in config.
// SLO/SLA targets must be in (0,1); latency_within_threshold requires ThresholdMs > 0.
func ValidateCatalog(cat Catalog) error {
	sliIDs := map[string]SliDefinition{}
	for i, sli := range cat.SLIs {
		if strings.TrimSpace(sli.SliID) == "" {
			return fmt.Errorf("slis[%d]: empty sli_id", i)
		}
		if _, dup := sliIDs[sli.SliID]; dup {
			return fmt.Errorf("duplicate sli_id %q", sli.SliID)
		}
		switch sli.Kind {
		case KindRequestBased, KindTimeBased, KindAsyncOperationResult, KindLatencyWithinThreshold:
		default:
			return fmt.Errorf("sli %q: unsupported measurement kind", sli.SliID)
		}
		if sli.Kind == KindLatencyWithinThreshold {
			if sli.ThresholdMs == nil || !isFinite(*sli.ThresholdMs) || *sli.ThresholdMs <= 0 {
				return fmt.Errorf("sli %q: latency_within_threshold requires threshold_ms > 0", sli.SliID)
			}
		}
		if strings.Contains(sli.SliID, "latency_p99") {
			return fmt.Errorf("sli %q: misleading id; use latency_within_threshold + threshold_ms", sli.SliID)
		}
		sliIDs[sli.SliID] = sli
	}
	sloIDs := map[string]struct{}{}
	for i, slo := range cat.SLOs {
		if strings.TrimSpace(slo.SloID) == "" {
			return fmt.Errorf("slos[%d]: empty slo_id", i)
		}
		if _, dup := sloIDs[slo.SloID]; dup {
			return fmt.Errorf("duplicate slo_id %q", slo.SloID)
		}
		if _, err := ValidateTarget(slo.Target); err != nil {
			return fmt.Errorf("slo %q: %w", slo.SloID, err)
		}
		if slo.Window == "" {
			return fmt.Errorf("slo %q: window required", slo.SloID)
		}
		if slo.Model != RequestBased && slo.Model != TimeBased {
			return fmt.Errorf("slo %q: invalid model %q", slo.SloID, slo.Model)
		}
		if _, ok := sliIDs[slo.SliID]; !ok {
			return fmt.Errorf("slo %q: unknown sli_id %q", slo.SloID, slo.SliID)
		}
		if (sliIDs[slo.SliID].Kind == KindTimeBased) != (slo.Model == TimeBased) {
			return fmt.Errorf("slo %q: budget model does not match SLI units", slo.SloID)
		}
		sloIDs[slo.SloID] = struct{}{}
	}
	slaIDs := map[string]bool{}
	for i, sla := range cat.SLAs {
		if strings.TrimSpace(sla.SlaID) == "" {
			return fmt.Errorf("slas[%d]: empty sla_id", i)
		}
		if slaIDs[sla.SlaID] {
			return fmt.Errorf("duplicate sla_id %q", sla.SlaID)
		}
		slaIDs[sla.SlaID] = true
		if _, err := ValidateTarget(sla.Target); err != nil {
			return fmt.Errorf("sla %q: %w", sla.SlaID, err)
		}
		if _, ok := sloIDs[sla.SloID]; !ok {
			return fmt.Errorf("sla %q: unknown slo_id %q", sla.SlaID, sla.SloID)
		}
	}
	return nil
}

// FixtureExampleCatalog is for tests/docs only — not a daemon default.
// Numeric SLO targets here are fixture values, not product policy.
func FixtureExampleCatalog() Catalog {
	threshold := 300.0
	return Catalog{
		SLIs: []SliDefinition{
			{SliID: "api.request.success_ratio", Kind: KindRequestBased, Description: "Non-5xx / all API requests"},
			{
				SliID: "api.request.latency_within_threshold", Kind: KindLatencyWithinThreshold,
				Description: "Share of requests with latency ≤ threshold_ms", ThresholdMs: &threshold,
			},
			{SliID: "api.availability", Kind: KindTimeBased, Description: "Healthy / eligible duration"},
			{SliID: "ops.async_success_ratio", Kind: KindAsyncOperationResult, Description: "Terminal success / eligible async ops"},
		},
		SLOs: []SloDefinition{
			// Fixture-only numbers for golden/HTTP tests — not approved production targets.
			{SloID: "api.availability.30d", SliID: "api.request.success_ratio", Target: 0.999, Window: "30d", Model: RequestBased},
			{SloID: "api.availability.1h", SliID: "api.availability", Target: 0.99, Window: "1h", Model: TimeBased},
		},
		SLAs: nil,
	}
}
