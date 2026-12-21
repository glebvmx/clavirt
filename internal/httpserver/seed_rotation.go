package httpserver

import (
	"context"
	"github.com/glebvmx/clavirt/internal/domain"
)

func (s *APIService) seedRotation(ctx context.Context, vm string, action string, body map[string]any, query map[string][]string) (int, map[string]any) {
	if action == "preview" {
		if len(query) != 0 || len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "seed preview requires empty body and no query", nil)
		}
		p, e := s.Ex.PreviewSeedKey(ctx, vm)
		if e != nil {
			return mapErr(e)
		}
		return 200, map[string]any{"preview": p}
	}
	if len(query) != 0 || len(body) != 3 {
		return 400, errBody(domain.CodeUsage, "seed rotation requires exactly profile_sha256, expected_version, client_token", nil)
	}
	hash, ok1 := body["profile_sha256"].(string)
	token, ok2 := body["client_token"].(string)
	v, e := optionalInt(body, "expected_version")
	if !ok1 || !ok2 || e != nil || v == nil || *v < 1 {
		return 400, errBody(domain.CodeUsage, "invalid seed rotation request", nil)
	}
	op, e := s.Ex.RotateSeedKey(ctx, vm, hash, token, *v, action == "resume")
	return opResult(op, e)
}
