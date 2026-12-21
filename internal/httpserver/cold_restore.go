package httpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	"math"
)

func (s *APIService) coldRestore(ctx context.Context, vmID string, body map[string]any, action string) (int, map[string]any) {
	return s.coldRestoreOrRecovery(ctx, vmID, body, action, false)
}
func (s *APIService) coldRestoreOrRecovery(ctx context.Context, vmID string, body map[string]any, action string, recovery bool) (int, map[string]any) {
	for k := range body {
		if k != "expected_version" && k != "backup_operation_id" && k != "idempotency_key" {
			return 400, errBody(domain.CodeUsage, "unknown restore field", nil)
		}
	}
	version, err := expectVersion(body)
	valid := err == nil && version > 0
	switch v := body["expected_version"].(type) {
	case float64:
		valid = valid && v <= 9007199254740991 && math.Trunc(v) == v
	case int, int64, json.Number:
	default:
		valid = false
	}
	backup, _ := body["backup_operation_id"].(string)
	key, _ := body["idempotency_key"].(string)
	if !valid || backup == "" || key == "" {
		return 400, errBody(domain.CodeUsage, "restore requires positive exact expected_version, backup_operation_id and idempotency_key", nil)
	}
	spec := executor.ColdRestoreSpec{VMID: vmID, ExpectedVersion: version, BackupOperationID: backup, IdempotencyKey: key}
	var op domain.Operation
	if recovery {
		op, err = s.Ex.ExecuteColdRecovery(ctx, spec, action)
	} else {
		op, err = s.Ex.ExecuteColdRestore(ctx, spec, action)
	}
	code, payload := opResult(op, err)
	if op.OperationID != "" {
		payload["operation"] = opToMap(op)
		var receipt map[string]any
		var readErr error
		if recovery {
			receipt, readErr = s.recoveryReceiptSummary(op.OperationID)
		} else {
			receipt, readErr = s.restoreReceiptSummary(op.OperationID)
		}
		if readErr != nil {
			return mapErr(readErr)
		}
		payload["receipt"] = receipt
	}
	return code, payload
}

// Public receipts expose journal progress and hashes, never XML, NativeJSON,
// private file paths or full retained inventory.
func (s *APIService) restoreReceiptSummary(id string) (map[string]any, error) {
	b, err := s.Ex.Store.RestoreBinding(id)
	if err != nil {
		return nil, err
	}
	r := map[string]any{"schema": "clavirt-cold-restore-receipt-v1", "operation_id": id, "vm_id": b.CurrentOwner.SourceVM.VmID, "backup_operation_id": b.BackupOperationID, "original_version": b.CurrentOwner.SourceVM.Version, "manifest_sha256": b.Archive.ManifestSHA256}
	if a, e := s.Ex.Store.RestoreArtifacts(id); e == nil {
		r["artifacts_sha256"] = store.RestoreArtifactsSHA256(a)
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if t, e := s.Ex.Store.RestoreTarget(id); e == nil {
		r["target_sha256"] = store.RestoreTargetSHA256(t)
		r["target_file_count"] = len(t.Files)
		copied, e := s.Ex.Store.RestoreCopyVerified(id)
		if e != nil {
			return nil, e
		}
		r["copied"] = copied
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if d, e := s.Ex.Store.RestoreDefinition(id); e == nil {
		r["definition_sha256"] = d.DomainSHA256
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if mode, e := s.Ex.Store.RestoreResolutionMode(id); e == nil {
		r["resolution_mode"] = mode
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if result, e := s.Ex.Store.RestoreResolution(id); e == nil {
		r["result_version"] = result.ResultVM.Version
		r["resolution_mode"] = result.Mode
		r["resolved"] = true
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	return r, nil
}
