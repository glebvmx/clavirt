package httpserver

import (
	"context"
	"encoding/json"
	"github.com/glebvmx/clavirt/internal/domain"
	"math"
)

func (s *APIService) copyNetwork(ctx context.Context, vm string, action string, body map[string]any, query map[string][]string) (int, map[string]any) {
	if action == "preview" {
		if len(query) != 0 || len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "copy network preview requires empty body and no query", nil)
		}
		p, e := s.Ex.PreviewCopyNetwork(ctx, vm)
		if e != nil {
			return mapErr(e)
		}
		return 200, map[string]any{"preview": p}
	}
	if len(query) != 0 || len(body) != 3 {
		return 400, errBody(domain.CodeUsage, "copy network maintenance requires exactly profile_sha256, expected_version, client_token", nil)
	}
	for k := range body {
		if k != "profile_sha256" && k != "expected_version" && k != "client_token" {
			return 400, errBody(domain.CodeUsage, "unknown copy network maintenance field", nil)
		}
	}
	hash, ok1 := body["profile_sha256"].(string)
	token, ok2 := body["client_token"].(string)
	validVersion := false
	switch x := body["expected_version"].(type) {
	case float64:
		validVersion = x > 0 && x <= 9007199254740991 && math.Trunc(x) == x
	case int, int64, json.Number:
		validVersion = true
	}
	v, e := optionalInt(body, "expected_version")
	if !ok1 || !ok2 || !validVersion || e != nil || v == nil || *v < 1 || uint64(*v) > 9007199254740991 {
		return 400, errBody(domain.CodeUsage, "invalid copy network maintenance request", nil)
	}
	op, e := s.Ex.ConfigureCopyNetwork(ctx, vm, hash, token, *v, action == "resume")
	return opResult(op, e)
}
