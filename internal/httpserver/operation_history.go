package httpserver

import (
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
	"net/url"
	"strconv"
)

// Public history deliberately excludes payload, client_token, and raw error text.
func operationSummary(op domain.Operation) map[string]any {
	return map[string]any{"operation_id": op.OperationID, "op_type": op.OpType, "vm_id": store.OperationTargetVMID(op), "status": op.Status, "stage": op.Stage, "error_code": op.ErrorCode, "created_at": op.CreatedAt, "updated_at": op.UpdatedAt}
}
func (s *APIService) operationHistory(q url.Values) (int, map[string]any) {
	for k, v := range q {
		if (k != "vm_id" && k != "status" && k != "type" && k != "limit" && k != "cursor") || len(v) != 1 || len(v[0]) > 1024 {
			return 400, errBody(domain.CodeUsage, "invalid history query", nil)
		}
	}
	limit := 30
	if raw := q.Get("limit"); raw != "" {
		n, e := strconv.Atoi(raw)
		if e != nil {
			return 400, errBody(domain.CodeUsage, "invalid limit", nil)
		}
		limit = n
	}
	ops, next, err := s.Ex.Store.ListOperations(q.Get("vm_id"), q.Get("status"), q.Get("type"), q.Get("cursor"), limit)
	if err != nil {
		return 400, errBody(domain.CodeUsage, "history query unavailable or invalid", nil)
	}
	out := []any{}
	for _, op := range ops {
		out = append(out, operationSummary(op))
	}
	return 200, map[string]any{"operations": out, "next_cursor": next}
}

func (s *APIService) operationDetailSummary(id string) (int, map[string]any) {
	op, err := s.Ex.Store.GetOperation(id)
	if err != nil {
		return 404, errBody(domain.CodeNotFound, "operation unavailable", nil)
	}
	return 200, map[string]any{"operation": operationSummary(op)}
}
