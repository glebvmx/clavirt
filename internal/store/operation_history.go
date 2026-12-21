package store

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"

	"github.com/glebvmx/clavirt/internal/domain"
)

type operationCursor struct {
	Created float64 `json:"created"`
	ID      string  `json:"id"`
}

// ListOperations is a read-only keyset page. Payload/client token are never exposed
// by the HTTP history adapter. No schema change or offset race on newly added rows.
func (s *Store) ListOperations(vmID, status, opType, cursor string, limit int) ([]domain.Operation, string, error) {
	if limit < 1 || limit > 100 {
		return nil, "", fmt.Errorf("limit must be 1..100")
	}
	if status != "" && status != "pending" && status != "running" && status != "blocked" && status != "succeeded" && status != "failed" && status != "resolved" {
		return nil, "", fmt.Errorf("invalid status")
	}
	var c operationCursor
	if cursor != "" {
		raw, e := base64.RawURLEncoding.DecodeString(cursor)
		if e != nil || len(raw) > 512 || json.Unmarshal(raw, &c) != nil || c.ID == "" || len(c.ID) > 256 || math.IsNaN(c.Created) || math.IsInf(c.Created, 0) || c.Created < 0 {
			return nil, "", fmt.Errorf("invalid cursor")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := `SELECT operation_id, op_type, vm_id, status, stage, error_code, error_message, created_at, updated_at, expected_vm_version, client_token, payload FROM operations WHERE 1=1`
	args := []any{}
	if vmID != "" {
		// Policy slots intentionally have vm_id NULL: their validated intent owns
		// the relationship. Never migrate/rewrite historical rows for a view.
		q += " AND (vm_id=? OR CASE WHEN op_type=? AND json_valid(payload) THEN json_extract(payload,'$.vm_id')=? ELSE 0 END)"
		args = append(args, vmID, string(OpBackupPolicySlot), vmID)
	}
	if status != "" {
		q += " AND status=?"
		args = append(args, status)
	}
	if opType != "" {
		q += " AND op_type=?"
		args = append(args, opType)
	}
	if cursor != "" {
		q += " AND (created_at < ? OR (created_at = ? AND operation_id < ?))"
		args = append(args, c.Created, c.Created, c.ID)
	}
	q += " ORDER BY created_at DESC, operation_id DESC LIMIT ?"
	args = append(args, limit+1)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := []domain.Operation{}
	for rows.Next() {
		op, e := scanOpRow(rows)
		if e != nil {
			return nil, "", e
		}
		out = append(out, op)
	}
	if e := rows.Err(); e != nil {
		return nil, "", e
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		last := out[len(out)-1]
		b, _ := json.Marshal(operationCursor{last.CreatedAt, last.OperationID})
		next = base64.RawURLEncoding.EncodeToString(b)
	}
	return out, next, nil
}

// ManagedPostgreSQLOperations returns recent journal entries associated with
// the published cluster in the current project's database.
func (s *Store) ManagedPostgreSQLOperations(cluster ProjectPostgreSQL) ([]domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT operation_id, op_type, vm_id, status, stage, error_code,
 error_message, created_at, updated_at, expected_vm_version, client_token, payload
FROM operations
WHERE (op_type=? AND operation_id=?) OR (op_type=? AND CASE WHEN json_valid(payload) THEN
 json_extract(payload,'$.id')=? AND json_extract(payload,'$.postgresql.id')=? ELSE 0 END) OR
 (op_type=? AND CASE WHEN json_valid(payload) THEN
 json_extract(payload,'$.vpc_id')=? AND json_extract(payload,'$.cluster_id')=? ELSE 0 END) OR
 (op_type=? AND CASE WHEN json_valid(payload) THEN
 json_extract(payload,'$.source.vpc_id')=? AND json_extract(payload,'$.source.cluster_id')=? ELSE 0 END)
ORDER BY created_at DESC, operation_id DESC LIMIT 20`, OpProjectManagedPostgreSQL,
		cluster.ManagedOperationID, OpProjectNetwork, cluster.Spec.VPCID, cluster.ID,
		OpManagedPostgreSQLBackupRequest, cluster.Spec.VPCID, cluster.ID,
		OpManagedPostgreSQLRestoreRequest, cluster.Spec.VPCID, cluster.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ops := []domain.Operation{}
	for rows.Next() {
		op, err := scanOpRow(rows)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	return ops, rows.Err()
}

// OperationTargetVMID projects the logical target for read-only views. A policy
// payload must pass the original immutable slot/id binding before its VM is used.
func OperationTargetVMID(op domain.Operation) string {
	if op.OpType != OpBackupPolicySlot {
		return op.VmID
	}
	slot, err := decodePolicySlot(op)
	if err != nil {
		return ""
	}
	return slot.VMID
}
