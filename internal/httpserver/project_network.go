package httpserver

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

func projectNetworkRoute(method string, parts []string) (read, write bool) {
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "v1" || parts[1] != "project-networks" {
		return false, false
	}
	if len(parts) == 2 {
		return method == http.MethodGet, method == http.MethodPost
	}
	if !projectResourceID(parts[2]) {
		return false, false
	}
	return method == http.MethodGet, method == http.MethodPut || method == http.MethodDelete
}

func (s *Server) projectNetworkRequest(r *http.Request, parts []string, body map[string]any, actor string) (int, map[string]any) {
	if r.URL.RawQuery != "" {
		return 400, errBody(domain.CodeUsage, "project networks accept no query parameters", nil)
	}
	executor := s.API.Ex
	if r.Method == http.MethodGet {
		if len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "empty project network read body required", nil)
		}
		networks, err := executor.Store.ProjectNetworks()
		if err != nil {
			return mapErr(err)
		}
		if len(parts) == 2 {
			return 200, map[string]any{"networks": networks}
		}
		for _, network := range networks {
			if network.ID == parts[2] {
				return 200, map[string]any{"network": network}
			}
		}
		return 404, errBody(domain.CodeNotFound, "project network not found", nil)
	}
	if token, ok := body["client_token"].(string); !ok || token == "" || len(token) > 256 {
		return 400, errBody(domain.CodeUsage, "original intent token required", nil)
	}
	if _, exists := body["expected_version"]; !exists || body["expected_version"] == nil {
		return 400, errBody(domain.CodeUsage, "explicit project network version required", nil)
	}
	for key := range body {
		switch key {
		case "client_token", "expected_version":
			continue
		case "name", "cidr", "vpc_id", "security_groups":
			if r.Method != http.MethodDelete && body[key] != nil {
				continue
			}
		}
		return 400, errBody(domain.CodeUsage, "unsupported project network field", nil)
	}
	s.Project.bindIntent(body, actor)
	token := body["client_token"].(string)
	delete(body, "client_token")
	raw, err := json.Marshal(body)
	if err != nil {
		return 400, errBody(domain.CodeUsage, "invalid project network request", nil)
	}
	var request store.ProjectNetworkRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return 400, errBody(domain.CodeUsage, "invalid project network request", nil)
	}
	if len(parts) == 3 {
		request.ID = parts[2]
	}
	request.Delete = r.Method == http.MethodDelete
	op, plan, err := executor.ExecuteProjectNetwork(r.Context(), request, token)
	code, payload := opResult(op, err)
	if op.OperationID != "" {
		payload["operation"] = opToMap(op)
	}
	if code == 200 && plan.After != nil {
		payload["network"] = plan.After
	}
	return code, payload
}
