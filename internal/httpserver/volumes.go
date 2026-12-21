package httpserver

import (
	"context"
	"math"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/provisioner"
)

func (s *APIService) handleVolume(ctx context.Context, vm, volume, action string, body map[string]any) (int, map[string]any) {
	for k := range body {
		if k != "expected_version" && k != "size_gb" && k != "client_token" && k != "reconcile" && k != "target" && k != "serial" {
			return 400, errBody(domain.CodeUsage, "unknown volume request field", nil)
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
	if !ok || (!s.Ex.Store.ProjectScoped() && len(token) > 128) {
		return 400, errBody(domain.CodeUsage, "client_token required", nil)
	}
	if action == "retire-after-promotion" {
		if !s.Ex.Store.ProjectScoped() || volume != "data-1" || len(body) != 2 {
			return 400, errBody(domain.CodeUsage, "retirement requires exact original DATA ID, VM version and token", nil)
		}
		op, due, err := s.Ex.ScheduleSSDDataErase(ctx, vm, version, token)
		code, reply := opResult(op, err)
		if err == nil {
			reply["not_before_unix"] = due
		}
		return code, reply
	}
	mode := ""
	if v, present := body["reconcile"]; present {
		var ok bool
		mode, ok = v.(string)
		if !ok {
			return 400, errBody(domain.CodeUsage, "reconcile must be a string", nil)
		}
	}
	size := 0
	if _, present := body["size_gb"]; present {
		if f, ok := body["size_gb"].(float64); ok && math.Trunc(f) != f {
			return 400, errBody(domain.CodeUsage, "size_gb must be an integer", nil)
		}
		v, err := optionalInt(body, "size_gb")
		if err != nil || v == nil {
			return 400, errBody(domain.CodeUsage, "size_gb must be an integer", nil)
		}
		size = *v
	}
	request := provisioner.VolumeRequest{VMID: vm, Version: version, VolumeID: volume, Action: action, SizeGB: size, Token: token}
	for key, field := range map[string]*string{"target": &request.Target, "serial": &request.Serial} {
		if value, present := body[key]; present {
			text, valid := value.(string)
			if !valid || text == "" {
				return 400, errBody(domain.CodeUsage, key+" must be a nonempty string", nil)
			}
			*field = text
		}
	}
	op, err := s.Ex.ExecuteVolume(ctx, request, mode)
	return opResult(op, err)
}
