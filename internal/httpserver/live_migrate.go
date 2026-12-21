package httpserver

import (
	"context"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

func (s *APIService) migrateLive(ctx context.Context, id string, body map[string]any) (int, map[string]any) {
	for k := range body {
		switch k {
		case "expected_version", "idempotency_key", "source_node", "dest_node":
		default:
			return 400, errBody(domain.CodeUsage, "unknown live migration field", nil)
		}
	}
	version, err := expectVersion(body)
	if err != nil {
		return 400, errBody(domain.CodeUsage, err.Error(), nil)
	}
	key, _ := body["idempotency_key"].(string)
	source, _ := body["source_node"].(string)
	dest, _ := body["dest_node"].(string)
	op, err := s.Ex.MigrateLive(ctx, executor.LiveMigrateSpec{VmID: id, SourceNode: source, DestNode: dest, ExpectedVersion: version, IdempotencyKey: key})
	return opResult(op, err)
}
