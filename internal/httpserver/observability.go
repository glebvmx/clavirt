package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/observability"
)

// handleObservability serves read-only O01 routes under /v1/observability/*.
// Same auth gate as other /v1/* (enforced in Server.serve). No invented SLA/100%.
func (s *APIService) handleObservability(ctx context.Context, method string, parts []string, query url.Values) (int, map[string]any) {
	if method != http.MethodGet {
		return 404, errBody(domain.CodeNotFound, "route not found", nil)
	}
	if s.Obs == nil {
		return 404, errBody(domain.CodeNotFound, "observability not configured", nil)
	}
	for key, values := range query {
		if (key != "window" && key != "scope_type" && key != "scope_id" && key != "at") || len(values) != 1 || len(values[0]) > 256 {
			return 400, errBody(domain.CodeUsage, "invalid observability query", nil)
		}
	}
	tail := parts[2:]
	window := query.Get("window")
	scopeType := query.Get("scope_type")
	scopeID := query.Get("scope_id")
	at := query.Get("at")

	switch {
	case len(tail) == 1 && tail[0] == "sli":
		return 200, map[string]any{"slis": s.Obs.ListSLIs()}
	case len(tail) == 2 && tail[0] == "sli":
		resp, err := s.Obs.GetSLI(ctx, tail[1], window, scopeType, scopeID, at)
		if err != nil {
			return obsErr(err)
		}
		return 200, mustJSONMap(resp)
	case len(tail) == 1 && tail[0] == "slo":
		return 200, map[string]any{"slos": s.Obs.ListSLOs()}
	case len(tail) == 3 && tail[0] == "slo" && tail[2] == "report":
		rep, err := s.Obs.SLOReport(ctx, tail[1], window, scopeType, scopeID, at)
		if err != nil {
			return obsErr(err)
		}
		return 200, mustJSONMap(rep)
	case len(tail) == 1 && tail[0] == "sla":
		slas := s.Obs.ListSLAs()
		if slas == nil {
			slas = []observability.SlaDefinition{}
		}
		return 200, map[string]any{"slas": slas}
	case len(tail) == 3 && tail[0] == "sla" && tail[2] == "compliance":
		resp, err := s.Obs.SLACompliance(ctx, tail[1], window, scopeType, scopeID, at)
		if err != nil {
			return obsErr(err)
		}
		return 200, mustJSONMap(resp)
	case len(tail) == 2 && tail[0] == "alerts" && tail[1] == "budget":
		alerts, err := s.Obs.BudgetAlertHistory(ctx, window, scopeType, scopeID, at)
		if err != nil {
			return obsErr(err)
		}
		if alerts == nil {
			alerts = []observability.BudgetAlert{}
		}
		return 200, map[string]any{"alerts": alerts}
	default:
		return 404, errBody(domain.CodeNotFound, "route not found", nil)
	}
}

func obsErr(err error) (int, map[string]any) {
	msg := err.Error()
	if strings.Contains(msg, "not found") {
		return 404, errBody(domain.CodeNotFound, msg, nil)
	}
	return 400, errBody(domain.CodeUsage, msg, nil)
}

func mustJSONMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return errBody(domain.CodeInternal, "observability json encode failed", nil)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return errBody(domain.CodeInternal, "observability json decode failed", nil)
	}
	return m
}
