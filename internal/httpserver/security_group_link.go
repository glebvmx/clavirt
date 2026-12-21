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

func (s *APIService) securityGroupLink(ctx context.Context, id string, body map[string]any, query url.Values) (int, map[string]any) {
	if len(query) != 0 {
		return 400, errBody(domain.CodeUsage, "native port accepts no query", nil)
	}
	for key := range body {
		if key != "expected_version" && key != "expected_policy_version" && key != "client_token" && key != "action" && key != "reconcile" {
			return 400, errBody(domain.CodeUsage, "unknown native port field", nil)
		}
	}
	for _, key := range []string{"expected_version", "expected_policy_version", "client_token", "action"} {
		if value, ok := body[key]; !ok || value == nil {
			return 400, errBody(domain.CodeUsage, "explicit native port versions/token/action required", nil)
		}
	}
	rawBody := map[string]any{"vm_id": id}
	for k, v := range body {
		if k != "reconcile" {
			rawBody[k] = v
		}
	}
	raw, err := json.Marshal(rawBody)
	if err != nil || len(raw) > 4096 {
		return 400, errBody(domain.CodeUsage, "bounded native port request required", nil)
	}
	var r securitygroup.LinkRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&r); err != nil || dec.Decode(new(any)) != io.EOF {
		return 400, errBody(domain.CodeUsage, "invalid logical native port request", nil)
	}
	if err = r.Validate(); err != nil {
		return 400, errBody(domain.CodeUsage, err.Error(), nil)
	}
	mode := ""
	if v, present := body["reconcile"]; present {
		var ok bool
		mode, ok = v.(string)
		if !ok || (mode != "complete" && mode != "abort" && mode != "undispatched" && mode != "cold-contain" && mode != "cold-complete") {
			return 400, errBody(domain.CodeUsage, "invalid native port reconciliation", nil)
		}
	}
	op, err := s.Ex.ExecuteSecurityGroupLink(ctx, r, mode)
	return opResult(op, err)
}
