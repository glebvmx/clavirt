package httpserver

import (
	"context"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"math"
	"net/url"
)

func (s *APIService) reserveIP(ctx context.Context, vm string, body map[string]any, query url.Values) (int, map[string]any) {
	if len(query) != 0 {
		return 400, errBody(domain.CodeUsage, "IP reservation accepts no query parameters", nil)
	}
	for k := range body {
		if k != "expected_version" && k != "client_token" {
			return 400, errBody(domain.CodeUsage, "unknown IP reservation request field", nil)
		}
	}
	version, err := expectVersion(body)
	if err != nil {
		return 400, errBody(domain.CodeUsage, err.Error(), nil)
	}
	if f, ok := body["expected_version"].(float64); ok && math.Trunc(f) != f {
		return 400, errBody(domain.CodeUsage, "expected_version must be an integer", nil)
	}
	token, ok := body["client_token"].(string)
	if !ok {
		return 400, errBody(domain.CodeUsage, "client_token required", nil)
	}
	r := securitygroup.IPReservationRequest{VMID: vm, Version: version, Token: token}
	if err := r.Validate(); err != nil {
		return 400, errBody(domain.CodeUsage, err.Error(), nil)
	}
	op, err := s.Ex.ReserveIP(ctx, r)
	return opResult(op, err)
}
