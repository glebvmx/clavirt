package httpserver

import (
	"context"
	"encoding/json"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"math"
)

func (s *APIService) coldBackup(ctx context.Context, vmID string, body map[string]any, action string) (int, map[string]any) {
	for key := range body {
		if key != "expected_version" && key != "idempotency_key" {
			return 400, errBody(domain.CodeUsage, "unknown backup field", nil)
		}
	}
	version, err := expectVersion(body)
	if err != nil {
		return 400, errBody(domain.CodeUsage, err.Error(), nil)
	}
	validVersion := version > 0
	switch v := body["expected_version"].(type) {
	case float64:
		validVersion = validVersion && v <= 9007199254740991 && math.Trunc(v) == v
	case int, int64, json.Number:
	default:
		validVersion = false
	}
	if !validVersion {
		return 400, errBody(domain.CodeUsage, "expected_version must be a positive exact integer", nil)
	}
	key, _ := body["idempotency_key"].(string)
	spec := executor.ColdBackupSpec{VMID: vmID, ExpectedVersion: version, IdempotencyKey: key}
	var result executor.ColdBackupResult
	if action == "abort" {
		result, err = s.Ex.AbortColdBackup(ctx, spec)
	} else if action == "resume" {
		result, err = s.Ex.ResumeColdBackup(ctx, spec)
	} else {
		result, err = s.Ex.CollectColdBackup(ctx, spec)
	}
	code, payload := opResult(result.Operation, err)
	if result.Operation.OperationID != "" {
		payload["operation"] = opToMap(result.Operation)
	}
	if err == nil && result.Receipt != nil {
		payload["receipt"] = result.Receipt
	}
	return code, payload
}
