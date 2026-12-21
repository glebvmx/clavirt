package httpserver

import (
	"context"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"net/http"
)

func configuredCopyRequest(method, path string) bool {
	return method == http.MethodPost && (path == "/v1/vm-copies" || path == "/v1/vm-copies/preview" || path == "/v1/vm-copies/resume")
}

func (s *APIService) prepareCopy(ctx context.Context, action string, body map[string]any, query map[string][]string) (int, map[string]any) {
	if len(query) != 0 {
		return 400, errBody(domain.CodeUsage, "copy query fields unsupported", nil)
	}
	if action == "preview" {
		if len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "configured copy preview requires empty body", nil)
		}
		p, err := s.Ex.PreviewCopy(ctx)
		if err != nil {
			return mapErr(err)
		}
		return 200, map[string]any{"preview": p}
	}
	defineRetained := false
	if value, exists := body["define_retained"]; exists {
		flag, ok := value.(bool)
		if action != "resume" || !ok || !flag || len(body) != 4 {
			return 400, errBody(domain.CodeUsage, "define_retained=true is only supported on resume", nil)
		}
		defineRetained = true
	}
	if len(body) != 3 && !defineRetained {
		return 400, errBody(domain.CodeUsage, "copy requires exactly profile_sha256, expected_version, client_token", nil)
	}
	sha, ok1 := body["profile_sha256"].(string)
	token, ok2 := body["client_token"].(string)
	switch v := body["expected_version"].(type) {
	case float64:
		if v != 0 {
			return 400, errBody(domain.CodeUsage, "expected_version must be zero", nil)
		}
	case int:
		if v != 0 {
			return 400, errBody(domain.CodeUsage, "expected_version must be zero", nil)
		}
	default:
		return 400, errBody(domain.CodeUsage, "expected_version must be zero", nil)
	}
	v, e := optionalInt(body, "expected_version")
	if !ok1 || !ok2 || e != nil || v == nil || *v != 0 {
		return 400, errBody(domain.CodeUsage, "invalid copy request", nil)
	}
	r, err := s.Ex.PrepareCopy(ctx, executor.CopyRequest{DefineRetained: defineRetained, ProfileSHA256: sha, ExpectedVersion: *v, ClientToken: token}, action == "resume")
	if err != nil {
		return mapErr(err)
	}
	return 200, map[string]any{"operation": opToMap(r.Operation), "vm": r.VM, "reused": r.Reused, "boot_verified": false}
}
