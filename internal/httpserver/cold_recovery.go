package httpserver

import (
	"database/sql"
	"github.com/glebvmx/clavirt/internal/store"
)

// Public progress excludes native XML, source snapshots, all paths and PKI.
func (s *APIService) recoveryReceiptSummary(id string) (map[string]any, error) {
	p, err := s.Ex.Store.RestoreRecoveryPlan(id)
	if err != nil {
		return nil, err
	}
	b, err := s.Ex.Store.RestoreBinding(id)
	if err != nil {
		return nil, err
	}
	r := map[string]any{"schema": "clavirt-cold-recovery-receipt-v1", "operation_id": id, "vm_id": b.CurrentOwner.SourceVM.VmID, "backup_operation_id": b.BackupOperationID, "original_version": b.CurrentOwner.SourceVM.Version, "destination_node": p.Destination.NodeID, "manifest_sha256": b.Archive.ManifestSHA256}
	if h, e := s.Ex.Store.RecoverySourceHandoff(id); e == nil {
		r["source_handoff_sha256"] = store.RecoveryProofSHA256(h)
		r["source_evidence"] = "historical_platform_fenced_handoff"
		r["source_fresh"] = false
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if i, e := s.Ex.Store.RecoveryRetainedTargetIntent(id); e == nil {
		r["retained_target_xml_sha256"] = i.DomainSHA256
		r["retained_definition_preserved"] = true
		r["retained_registration_state"] = "UNKNOWN"
		if _, e := s.Ex.Store.RecoveryRetainedTargetResult(id); e == nil {
			r["retained_registration_state"] = "ABSENT_VERIFIED"
		} else if e != sql.ErrNoRows {
			return nil, e
		}
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if a, e := s.Ex.Store.RecoveryInputs(id); e == nil {
		r["inputs_sha256"] = store.RecoveryProofSHA256(a)
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if t, e := s.Ex.Store.RecoveryTarget(id); e == nil {
		r["target_sha256"] = store.RestoreTargetSHA256(t)
		r["target_file_count"] = len(t.Files)
		copied, e := s.Ex.Store.RecoveryCopyVerified(id)
		if e != nil {
			return nil, e
		}
		r["copied"] = copied
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if d, e := s.Ex.Store.RecoveryDefinition(id); e == nil {
		r["definition_sha256"] = d.DomainSHA256
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if m, e := s.Ex.Store.RecoveryResolutionMode(id); e == nil {
		r["resolution_mode"] = m
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	if x, e := s.Ex.Store.RecoveryResolution(id); e == nil {
		r["result_version"] = x.ResultVM.Version
		r["resolution_mode"] = x.Mode
		r["resolved"] = true
	} else if e != sql.ErrNoRows {
		return nil, e
	}
	return r, nil
}
