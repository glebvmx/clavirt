package httpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

func (s *Server) projectALBPreview(r *http.Request, body map[string]any) (int, map[string]any) {
	if r.URL.RawQuery != "" {
		return 400, errBody(domain.CodeUsage, "project ALB preview accepts no query parameters", nil)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return 400, errBody(domain.CodeUsage, "invalid project ALB request", nil)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var spec store.ProjectALBSpec
	if err := decoder.Decode(&spec); err != nil {
		return 400, errBody(domain.CodeUsage, "invalid project ALB request", nil)
	}
	files, err := s.API.Ex.Store.ProjectALBConfig(spec)
	if err != nil {
		return mapErr(err)
	}
	return 200, map[string]any{"configuration": files}
}

func projectALBRoute(method string, parts []string) (read, write bool) {
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "v1" || parts[1] != "project-albs" {
		return false, false
	}
	if len(parts) == 2 {
		return method == http.MethodGet, method == http.MethodPost
	}
	if parts[2] == "preview" {
		return method == http.MethodPost, false
	}
	if !projectResourceID(parts[2]) {
		return false, false
	}
	return method == http.MethodGet, method == http.MethodPut || method == http.MethodDelete
}

func projectALBView(record store.ProjectALB) map[string]any {
	return map[string]any{
		"id": record.ID, "name": record.Name, "version": record.Version,
		"frontend_ip": record.Frontend.String(), "spec": record.Spec,
	}
}

func (s *Server) projectALBRequest(r *http.Request, parts []string, body map[string]any, actor string) (int, map[string]any) {
	if r.URL.RawQuery != "" {
		return 400, errBody(domain.CodeUsage, "project ALBs accept no query parameters", nil)
	}
	if len(parts) == 3 && parts[2] == "preview" {
		return s.projectALBPreview(r, body)
	}
	if r.Method == http.MethodGet {
		if len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "empty project ALB read body required", nil)
		}
		networks, err := s.API.Ex.Store.ProjectNetworks()
		if err != nil {
			return mapErr(err)
		}
		balancers := make([]map[string]any, 0)
		for _, network := range networks {
			for _, record := range network.ALBs {
				if len(parts) == 3 && record.ID == parts[2] {
					return 200, map[string]any{"alb": projectALBView(record)}
				}
				balancers = append(balancers, projectALBView(record))
			}
		}
		if len(parts) == 2 {
			return 200, map[string]any{"albs": balancers}
		}
		return 404, errBody(domain.CodeNotFound, "project ALB not found", nil)
	}
	token, ok := body["client_token"].(string)
	if !ok || token == "" || len(token) > 256 || body["expected_version"] == nil {
		return 400, errBody(domain.CodeUsage, "original ALB intent token and version required", nil)
	}
	s.Project.bindIntent(body, actor)
	token = body["client_token"].(string)
	delete(body, "client_token")
	var req struct {
		store.ProjectALBSpec
		Name            string     `json:"name"`
		Frontend        netip.Addr `json:"frontend_ip"`
		ExpectedVersion int        `json:"expected_version"`
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return 400, errBody(domain.CodeUsage, "invalid project ALB request", nil)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || !projectResourceID(req.VPCID) {
		return 400, errBody(domain.CodeUsage, "invalid project ALB request", nil)
	}
	change := &store.ProjectALBChange{
		Name: req.Name, Frontend: req.Frontend, Spec: req.ProjectALBSpec,
		ExpectedVersion: req.ExpectedVersion, Delete: r.Method == http.MethodDelete,
	}
	if len(parts) == 3 {
		change.ID = parts[2]
	}
	if change.Delete && len(body) != 2 {
		return 400, errBody(domain.CodeUsage, "delete only accepts VPC ID, version and original intent", nil)
	}
	dispatch := store.ProjectNetworkRequest{ID: req.VPCID, ALB: change}
	op, plan, err := s.API.Ex.ExecuteProjectNetwork(r.Context(), dispatch, token)
	code, payload := opResult(op, err)
	if code != 200 || change.Delete {
		return code, payload
	}
	for _, record := range plan.After.ALBs {
		if (change.ID == "" && change.Name == record.Name) || change.ID == record.ID {
			payload["alb"] = projectALBView(record)
			break
		}
	}
	return code, payload
}
