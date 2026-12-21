package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

func (s *APIService) securityGroups(ctx context.Context, write bool, body map[string]any, query url.Values) (int, map[string]any) {
	if len(query) != 0 {
		return 400, errBody(domain.CodeUsage, "SG accepts no query parameters", nil)
	}
	if !write {
		if len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "empty SG read body required", nil)
		}
		state, err := s.Ex.Store.SecurityGroupsState()
		if err != nil {
			return mapErr(err)
		}
		members := make([]map[string]any, 0, len(state.Policy.Ports))
		for _, p := range state.Policy.Ports {
			members = append(members, map[string]any{"vm_id": p.ID, "groups": p.Groups})
		}
		return 200, map[string]any{"version": state.Version, "operation_id": state.OperationID, "groups": append([]securitygroup.Group{}, state.Policy.Groups...), "members": members}
	}
	for key := range body {
		if key != "expected_version" && key != "client_token" && key != "groups" && key != "members" && key != "reconcile" && key != "rebind" {
			return 400, errBody(domain.CodeUsage, "unknown SG request field", nil)
		}
	}
	for _, key := range []string{"expected_version", "client_token", "groups", "members"} {
		if value, ok := body[key]; !ok || value == nil {
			return 400, errBody(domain.CodeUsage, "explicit SG version/token/groups/members required", nil)
		}
	}
	rawBody := make(map[string]any, len(body))
	for k, v := range body {
		if k != "reconcile" {
			rawBody[k] = v
		}
	}
	raw, err := json.Marshal(rawBody)
	if err != nil || len(raw) > securitygroup.MaxInput {
		return 400, errBody(domain.CodeUsage, "bounded SG request required", nil)
	}
	var r securitygroup.Request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&r); err != nil || dec.Decode(new(any)) != io.EOF {
		return 400, errBody(domain.CodeUsage, "invalid SG logical request", nil)
	}
	if r.ExpectedVersion < 0 || len(r.Token) == 0 || len(r.Token) > 256 || len(r.Members) == 0 || len(r.Members) > 64 {
		return 400, errBody(domain.CodeUsage, "SG version/token and 1..64 members required", nil)
	}
	mode := ""
	if value, present := body["reconcile"]; present {
		var ok bool
		mode, ok = value.(string)
		if !ok || (mode != "complete" && mode != "abort" && mode != "undispatched") {
			return 400, errBody(domain.CodeUsage, "invalid SG reconciliation mode", nil)
		}
	}
	// The public route requires private scope even in a permissive legacy model.
	if s.Ex.SecurityGroupScope == nil {
		return 403, errBody(domain.CodePolicyDeny, "private SG profile required", nil)
	}
	op, err := s.Ex.ExecuteSecurityGroups(ctx, r, mode)
	return opResult(op, err)
}
