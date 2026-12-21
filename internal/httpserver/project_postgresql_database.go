package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"github.com/glebvmx/clavirt/internal/store"
)

func (s *Server) managedPostgreSQLDatabaseRequest(w http.ResponseWriter, r *http.Request, id string, body map[string]any, actor, role string, lookup bool, collection string) (code int, reply map[string]any) {
	if lookup {
		defer func() { reply["intent_lookup_contract"] = "v1" }()
	}
	if role != "owner" || s.Project.ManagedPostgreSQL == nil || !s.Project.ManagedPostgreSQL.AdditionalDatabaseRequests {
		return 403, errProject("policy_deny", "managed PostgreSQL database requires an enabled owner")
	}
	var input struct {
		VPCID           string                           `json:"vpc_id"`
		ExpectedVersion int                              `json:"expected_version"`
		ClientToken     string                           `json:"client_token"`
		LegacyDatabase  *store.ProjectPostgreSQLDatabase `json:"additional_database"`
		Database        *store.ManagedPostgreSQLDatabase `json:"database"`
		User            *store.ManagedPostgreSQLUser     `json:"user"`
	}
	raw, err := json.Marshal(body)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err != nil || decoder.Decode(&input) != nil || len(body) != 4 || r.URL.RawQuery != "" ||
		!projectResourceID(input.VPCID) || input.ExpectedVersion < 1 ||
		input.ClientToken == "" || len(input.ClientToken) > 256 {
		return 400, errProject("usage", "additional database requires the cluster, exact version and original intent")
	}
	if (input.LegacyDatabase == nil && input.Database == nil && input.User == nil) ||
		(input.User != nil && (input.Database != nil || input.LegacyDatabase != nil || collection == "databases")) ||
		(input.LegacyDatabase != nil && (input.Database != nil || collection == "users")) ||
		(input.Database != nil && collection == "users") {
		return 400, errProject("usage", "exactly one PostgreSQL child matching the collection is required")
	}
	s.Project.bindIntent(body, actor)
	token := body["client_token"].(string)
	request := store.ProjectNetworkRequest{ID: input.VPCID, PostgreSQL: &store.ProjectPostgreSQLChange{
		ID: id, ExpectedVersion: input.ExpectedVersion, AdditionalDatabase: input.LegacyDatabase, User: input.User, Database: input.Database,
	}}
	if lookup {
		op, _, found, err := s.API.Ex.Store.ReplayProjectNetwork(request, token)
		if err != nil {
			return mapErr(err)
		}
		if !found {
			return 404, errProject("not_found", "additional database intent not found")
		}
		return 200, map[string]any{"operation": operationSummary(op)}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 140*time.Second)
	defer cancel()
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(145 * time.Second))
	defer func() { _ = controller.SetWriteDeadline(time.Now().Add(15 * time.Second)) }()
	op, _, err := s.API.Ex.ExecuteProjectNetwork(ctx, request, token)
	return opResult(op, err)
}

var managedPostgreSQLChildName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,62}$`)

func managedPostgreSQLChildRoute(method string, parts []string) (read, write bool) {
	if len(parts) < 4 || len(parts) > 5 || parts[0] != "v1" || parts[1] != "project-managed-postgresql" ||
		!projectResourceID(parts[2]) || (parts[3] != "users" && parts[3] != "databases") {
		return false, false
	}
	if len(parts) == 5 {
		return method == http.MethodGet && managedPostgreSQLChildName.MatchString(parts[4]), false
	}
	return method == http.MethodGet, method == http.MethodPost
}

func (s *Server) readManagedPostgreSQLChild(r *http.Request, parts []string, body map[string]any) (int, map[string]any) {
	if r.URL.RawQuery != "" || len(body) != 0 {
		return 400, errProject("usage", "empty managed PostgreSQL read body required")
	}
	cluster, found, err := s.findManagedPostgreSQL(parts[2], "")
	if err != nil {
		return mapErr(err)
	}
	if !found {
		return 404, errProject("not_found", "managed PostgreSQL cluster not found")
	}
	meta, err := s.managedPostgreSQLReadMetadata(cluster)
	if err != nil {
		return mapErr(err)
	}
	out := map[string]any{"cluster_id": cluster.ID, "cluster_version": cluster.Version, "vpc_id": cluster.Spec.VPCID}
	if parts[3] == "users" {
		users := []store.ManagedPostgreSQLUser{{Name: meta.AppRole}}
		if old := cluster.AdditionalDatabase; old != nil {
			users = append(users, store.ManagedPostgreSQLUser{Name: old.Role})
		}
		users = append(users, cluster.Users...)
		if len(parts) == 4 {
			out["users"] = users
			return 200, out
		}
		for _, user := range users {
			if user.Name == parts[4] {
				out["user"] = user
				return 200, out
			}
		}
	} else {
		databases := []store.ManagedPostgreSQLDatabase{{Name: meta.DatabaseName, Owner: meta.AppRole,
			AppsGroup: cluster.Spec.AppsGroup, AppsSubnetID: cluster.Spec.AppsSubnetID}}
		if old := cluster.AdditionalDatabase; old != nil {
			databases = append(databases, store.ManagedPostgreSQLDatabase{Name: old.Name, Owner: old.Role,
				AppsGroup: old.AppsGroup, AppsSubnetID: old.AppsSubnetID})
		}
		databases = append(databases, cluster.Databases...)
		if len(parts) == 4 {
			out["databases"] = databases
			return 200, out
		}
		for _, database := range databases {
			if database.Name == parts[4] {
				out["database"] = database
				return 200, out
			}
		}
	}
	return 404, errProject("not_found", "managed PostgreSQL child not found")
}
