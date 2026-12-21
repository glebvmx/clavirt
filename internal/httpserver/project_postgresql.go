package httpserver

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

func projectPostgreSQLRoute(method string, parts []string) (read, write bool) {
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "v1" || parts[1] != "project-postgresql" {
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

func projectPostgreSQLView(record store.ProjectPostgreSQL) map[string]any {
	result := map[string]any{"id": record.ID, "name": record.Name, "version": record.Version, "spec": record.Spec}
	if record.ManagedOperationID != "" {
		result["managed"] = true
		if record.StandbyRetired {
			result["standby_retired"] = true
		}
	}
	if record.AdditionalDatabase != nil {
		result["additional_database"] = record.AdditionalDatabase
	}
	return result
}

func (s *Server) projectPostgreSQLRequest(r *http.Request, parts []string, body map[string]any, actor string) (int, map[string]any) {
	if r.URL.RawQuery != "" {
		return 400, errBody(domain.CodeUsage, "project PostgreSQL accepts no query parameters", nil)
	}
	if r.Method == http.MethodGet {
		if len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "empty project PostgreSQL read body required", nil)
		}
		networks, err := s.API.Ex.Store.ProjectNetworks()
		if err != nil {
			return mapErr(err)
		}
		clusters := make([]map[string]any, 0)
		for _, network := range networks {
			for _, cluster := range network.PostgreSQL {
				if len(parts) == 3 && cluster.ID == parts[2] {
					result := map[string]any{"cluster": projectPostgreSQLView(cluster)}
					if cluster.ManagedOperationID != "" {
						metadata, err := s.managedPostgreSQLReadMetadata(cluster)
						if err != nil {
							return mapErr(err)
						}
						result["managed"] = metadata
						ops, err := s.API.Ex.Store.ManagedPostgreSQLOperations(cluster)
						if err != nil {
							return 503, errProject("unavailable", "managed PostgreSQL journal unavailable")
						}
						events := make([]any, 0, len(ops))
						for _, op := range ops {
							event := operationSummary(op)
							if op.OpType == store.OpProjectNetwork {
								event["op_type"] = "managed_postgresql_change"
							}
							events = append(events, event)
						}
						result["operations"] = events
					}
					return 200, result
				}
				clusters = append(clusters, projectPostgreSQLView(cluster))
			}
		}
		if len(parts) == 2 {
			return 200, map[string]any{"clusters": clusters}
		}
		return 404, errBody(domain.CodeNotFound, "project PostgreSQL cluster not found", nil)
	}
	token, ok := body["client_token"].(string)
	if !ok || token == "" || len(token) > 256 || body["expected_version"] == nil {
		return 400, errBody(domain.CodeUsage, "original PostgreSQL intent token and version required", nil)
	}
	s.Project.bindIntent(body, actor)
	token = body["client_token"].(string)
	delete(body, "client_token")
	var req struct {
		store.ProjectPostgreSQLSpec
		Name            string `json:"name"`
		ExpectedVersion int    `json:"expected_version"`
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return 400, errBody(domain.CodeUsage, "invalid PostgreSQL request", nil)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || !projectResourceID(req.VPCID) {
		return 400, errBody(domain.CodeUsage, "invalid PostgreSQL request", nil)
	}
	change := &store.ProjectPostgreSQLChange{
		Name: req.Name, Spec: req.ProjectPostgreSQLSpec, ExpectedVersion: req.ExpectedVersion,
		Delete: r.Method == http.MethodDelete,
	}
	if len(parts) == 3 {
		change.ID = parts[2]
	}
	if change.Delete && len(body) != 2 {
		return 400, errBody(domain.CodeUsage, "delete only accepts VPC ID, version and original intent", nil)
	}
	dispatch := store.ProjectNetworkRequest{ID: req.VPCID, PostgreSQL: change}
	op, plan, err := s.API.Ex.ExecuteProjectNetwork(r.Context(), dispatch, token)
	code, payload := opResult(op, err)
	if code != 200 || change.Delete {
		return code, payload
	}
	for _, record := range plan.After.PostgreSQL {
		if (change.ID == "" && change.Name == record.Name) || change.ID == record.ID {
			payload["cluster"] = projectPostgreSQLView(record)
			break
		}
	}
	return code, payload
}
