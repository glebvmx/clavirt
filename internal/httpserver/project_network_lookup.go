package httpserver

import (
	"net/http"

	"github.com/glebvmx/clavirt/internal/domain"
)

// The original request and before/after plan are read from the owner journal.
// The token stays in the POST body and is bound to the authenticated actor.
func (s *Server) lookupProjectNetworkIntent(r *http.Request, id string, body map[string]any, actor string) (int, map[string]any) {
	respond := func(code int, result map[string]any) (int, map[string]any) {
		result["project_network_lookup_contract"] = "v1"
		return code, result
	}
	token, ok := body["client_token"].(string)
	if r.URL.RawQuery != "" || len(body) != 1 || !ok || token == "" || len(token) > 256 {
		return respond(400, errBody(domain.CodeUsage, "original network intent token required", nil))
	}
	op, request, plan, found, err := s.API.Ex.Store.LookupProjectNetworkIntent(s.Project.intentToken(actor, token))
	if err != nil {
		code, result := mapErr(err)
		return respond(code, result)
	}
	if !found || request.ID != id || request.Delete || request.ALB != nil || request.PostgreSQL != nil || request.ManagedPostgreSQLOperationID != "" {
		return respond(404, errBody(domain.CodeNotFound, "network intent not found", nil))
	}
	return respond(200, map[string]any{"operation": operationSummary(op), "request": request, "plan": plan})
}

// A portal operator may recover the status of their own write after a lost
// response. The owner-only route above also exposes the plan and request.
func (s *Server) lookupProjectNetworkReceipt(r *http.Request, body map[string]any, actor string) (int, map[string]any) {
	token, ok := body["client_token"].(string)
	if r.URL.RawQuery != "" || len(body) != 1 || !ok || token == "" || len(token) > 256 {
		return 400, errBody(domain.CodeUsage, "original network intent token required", nil)
	}
	op, request, _, found, err := s.API.Ex.Store.LookupProjectNetworkIntent(s.Project.intentToken(actor, token))
	if err != nil {
		return mapErr(err)
	}
	// An ALB PUT uses the VPC journal. Only its actor-bound summary is
	// available here, never the VPC request or the before/after images.
	if !found || request.Delete || request.ALB != nil && (request.ALB.ID == "" || request.ALB.Delete) ||
		request.PostgreSQL != nil || request.ManagedPostgreSQLOperationID != "" {
		payload := errBody(domain.CodeNotFound, "network intent not found", nil)
		payload["intent_lookup_contract"] = "v1"
		return 404, payload
	}
	return 200, map[string]any{"operation": operationSummary(op)}
}
