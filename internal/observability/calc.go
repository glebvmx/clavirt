package observability

import (
	"fmt"
	"math"
)

func isFinite(x float64) bool {
	return !math.IsNaN(x) && !math.IsInf(x, 0)
}

// ValidateTarget requires target ∈ (0, 1) exclusive (target=1 ⇒ Inf budget illegal in JSON).
func ValidateTarget(target float64) (float64, error) {
	if !isFinite(target) {
		return 0, fmt.Errorf("target must be a finite number")
	}
	if !(target > 0.0 && target < 1.0) {
		return 0, fmt.Errorf("target must be in (0, 1) exclusive")
	}
	return target, nil
}

// ValidateMeasured requires measured ∈ [0, 1] and finite.
func ValidateMeasured(measured float64) (float64, error) {
	if !isFinite(measured) {
		return 0, fmt.Errorf("measured must be a finite number")
	}
	if measured < 0.0 || measured > 1.0 {
		return 0, fmt.Errorf("measured must be in [0, 1]")
	}
	return measured, nil
}

// RequestSuccessRatio returns measured SLI and completeness.
func RequestSuccessRatio(good, total int) (*float64, Completeness) {
	if total < 0 || good < 0 || good > total {
		return nil, Unknown
	}
	if total == 0 {
		return nil, NoData
	}
	v := float64(good) / float64(total)
	return &v, Complete
}

// LatencyThresholdShare is the same ratio shape as request success.
func LatencyThresholdShare(within, total int) (*float64, Completeness) {
	return RequestSuccessRatio(within, total)
}

// TimeAvailabilityRatio = healthy / eligible seconds.
func TimeAvailabilityRatio(healthySeconds, eligibleSeconds float64) (*float64, Completeness) {
	if !isFinite(healthySeconds) || !isFinite(eligibleSeconds) {
		return nil, Unknown
	}
	if eligibleSeconds < 0 || healthySeconds < 0 || healthySeconds > eligibleSeconds {
		return nil, Unknown
	}
	if eligibleSeconds == 0 {
		return nil, NoData
	}
	v := healthySeconds / eligibleSeconds
	return &v, Complete
}

// RequestErrorBudget: allowed_bad=(1-target)*eligible; consumed=bad/allowed_bad.
func RequestErrorBudget(target float64, eligibleRequests, badRequests int) (ErrorBudget, error) {
	return requestBudgetCounts(target, float64(eligibleRequests), float64(badRequests))
}

// Prometheus increase() estimates are fractional. Preserve request units/counts
// instead of silently truncating them to integers before computing a budget.
func requestBudgetCounts(target, eligible, bad float64) (ErrorBudget, error) {
	budget, err := TimeErrorBudget(target, eligible, bad)
	if err != nil {
		return ErrorBudget{}, err
	}
	budget.Model = RequestBased
	budget.EligibleUnit = UnitRequests
	return budget, nil
}

// TimeErrorBudget mirrors RequestErrorBudget with seconds units.
func TimeErrorBudget(target, eligibleSeconds, badSeconds float64) (ErrorBudget, error) {
	t, err := ValidateTarget(target)
	if err != nil {
		return ErrorBudget{}, err
	}
	if !isFinite(eligibleSeconds) || !isFinite(badSeconds) {
		return ErrorBudget{}, fmt.Errorf("eligible_seconds/bad_seconds must be finite")
	}
	if eligibleSeconds <= 0 {
		return ErrorBudget{}, fmt.Errorf("eligible_seconds must be > 0")
	}
	if badSeconds < 0 || badSeconds > eligibleSeconds {
		return ErrorBudget{}, fmt.Errorf("bad_seconds out of range")
	}
	allowed := (1.0 - t) * eligibleSeconds
	consumed := badSeconds / allowed
	if _, err := jsonSafeFloat(consumed); err != nil {
		return ErrorBudget{}, err
	}
	return ErrorBudget{
		Model:                TimeBased,
		Eligible:             eligibleSeconds,
		EligibleUnit:         UnitSeconds,
		AllowedBad:           allowed,
		Bad:                  badSeconds,
		ConsumedBudgetRatio:  consumed,
		RemainingBudgetRatio: 1.0 - consumed,
	}, nil
}

// WindowBurnRate = (1 - measured) / (1 - target). Not short_consumed/long_consumed.
func WindowBurnRate(measuredSLI, target float64) (float64, error) {
	t, err := ValidateTarget(target)
	if err != nil {
		return 0, err
	}
	m, err := ValidateMeasured(measuredSLI)
	if err != nil {
		return 0, err
	}
	return jsonSafeFloat((1.0 - m) / (1.0 - t))
}

// BuildSloReport: objective_met and error_budget only when completeness == complete.
func BuildSloReport(
	sloID, sliID string,
	target float64,
	window string,
	measured *float64,
	completeness Completeness,
	model BudgetModel,
	eligible, bad *float64,
	units string,
) SloReport {
	if units == "" {
		units = "ratio"
	}
	t, err := ValidateTarget(target)
	if err != nil {
		return SloReport{
			SloID: sloID, SliID: sliID, Target: nil, Window: window,
			MeasuredSLI: nil, ObjectiveMet: nil, ErrorBudget: nil,
			Units: units, DataCompleteness: Unknown,
		}
	}
	tp := t

	if completeness != Complete {
		var measuredOut *float64
		if (completeness == Stale || completeness == Partial) && measured != nil &&
			isFinite(*measured) && *measured >= 0.0 && *measured <= 1.0 {
			m := *measured
			measuredOut = &m
		}
		return SloReport{
			SloID: sloID, SliID: sliID, Target: &tp, Window: window,
			MeasuredSLI: measuredOut, ObjectiveMet: nil, ErrorBudget: nil,
			Units: units, DataCompleteness: completeness,
		}
	}

	if measured == nil || !isFinite(*measured) {
		return SloReport{
			SloID: sloID, SliID: sliID, Target: &tp, Window: window,
			MeasuredSLI: nil, ObjectiveMet: nil, ErrorBudget: nil,
			Units: units, DataCompleteness: Unknown,
		}
	}
	m, err := ValidateMeasured(*measured)
	if err != nil {
		return SloReport{
			SloID: sloID, SliID: sliID, Target: &tp, Window: window,
			MeasuredSLI: nil, ObjectiveMet: nil, ErrorBudget: nil,
			Units: units, DataCompleteness: Unknown,
		}
	}
	mp := m
	met := m >= t

	var eb *ErrorBudget
	if eligible != nil || bad != nil {
		invalid := func(comp Completeness) SloReport {
			return BuildSloReport(sloID, sliID, target, window, nil, comp, model, nil, nil, units)
		}
		if eligible == nil || bad == nil || !isFinite(*eligible) || !isFinite(*bad) || *eligible < 0 || *bad < 0 || *bad > *eligible {
			return invalid(Unknown)
		}
		if *eligible == 0 {
			return invalid(NoData)
		}
		if math.Abs(((*eligible-*bad)/(*eligible))-m) > 1e-12 {
			return invalid(Unknown)
		}
		var budget ErrorBudget
		var bErr error
		if model == RequestBased {
			budget, bErr = requestBudgetCounts(t, *eligible, *bad)
		} else {
			budget, bErr = TimeErrorBudget(t, *eligible, *bad)
		}
		if bErr != nil {
			return invalid(Unknown)
		}
		eb = &budget
	}

	return SloReport{
		SloID: sloID, SliID: sliID, Target: &tp, Window: window,
		MeasuredSLI: &mp, ObjectiveMet: &met, ErrorBudget: eb,
		Units: units, DataCompleteness: Complete,
	}
}

// SlaCompliance: never green when not complete.
func SlaCompliance(measured *float64, slaTarget float64, completeness Completeness, exclusionsApplied bool) SlaComplianceResponse {
	if completeness != Complete || measured == nil || !isFinite(*measured) {
		comp := completeness
		if completeness == Complete {
			comp = Unknown
		}
		var st *float64
		if isFinite(slaTarget) {
			v := slaTarget
			st = &v
		}
		return SlaComplianceResponse{
			Compliant: nil, SlaTarget: st, Measured: nil,
			DataCompleteness: comp, ExclusionsApplied: exclusionsApplied,
		}
	}
	st, err := ValidateTarget(slaTarget)
	if err != nil {
		return SlaComplianceResponse{
			Compliant: nil, SlaTarget: nil, Measured: nil,
			DataCompleteness: Unknown, ExclusionsApplied: exclusionsApplied,
		}
	}
	m, err := ValidateMeasured(*measured)
	if err != nil {
		return SlaComplianceResponse{
			Compliant: nil, SlaTarget: nil, Measured: nil,
			DataCompleteness: Unknown, ExclusionsApplied: exclusionsApplied,
		}
	}
	ok := m >= st
	stp, mp := st, m
	return SlaComplianceResponse{
		Compliant: &ok, SlaTarget: &stp, Measured: &mp,
		DataCompleteness: Complete, ExclusionsApplied: exclusionsApplied,
	}
}
