package store

import (
	"database/sql"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// Bounded public telemetry; never owner-instance, source payload or raw proof.
type BackupPolicyPublicationSummary struct {
	SourceBindingSHA256    string    `json:"source_binding_sha256"`
	SnapshotSHA256         string    `json:"snapshot_sha256"`
	TargetHost             string    `json:"target_host"`
	PublicationKeySHA256   string    `json:"publication_key_sha256"`
	CaptureOperationID     string    `json:"capture_operation_id"`
	CaptureSourceVersion   int       `json:"capture_source_version"`
	CheckpointOwnerVersion int       `json:"checkpoint_owner_version"`
	VMCapturedAt           time.Time `json:"vm_captured_at"`
	SnapshotStartedAt      time.Time `json:"snapshot_started_at"`
	PublishedAt            time.Time `json:"published_at"`
	VerifiedAt             time.Time `json:"verified_at"`
	Historical             bool      `json:"historical"`
}
type BackupPolicySlotObservation struct {
	Schema                 int                             `json:"schema"`
	OperationID            string                          `json:"operation_id"`
	SlotKey                string                          `json:"slot_key"`
	Slot                   BackupPolicySlotIntent          `json:"slot"`
	State                  string                          `json:"state"`
	Status                 domain.OpStatus                 `json:"status"`
	Stage                  string                          `json:"stage"`
	Reason                 string                          `json:"reason"`
	FailureReason          string                          `json:"failure_reason"`
	Attempts               int                             `json:"attempts"`
	WorkerCurrent          bool                            `json:"worker_current"`
	WorkerLive             bool                            `json:"worker_live"`
	Owner                  BackupOwnerObservation          `json:"owner"`
	CheckpointPrepared     bool                            `json:"checkpoint_prepared"`
	CheckpointOwnerMatches bool                            `json:"checkpoint_owner_matches"`
	Publication            *BackupPolicyPublicationSummary `json:"publication"`
	ObservedAt             time.Time                       `json:"observed_at"`
	PolicyCompleted        bool                            `json:"policy_completed"`
	ExecutionGranted       bool                            `json:"execution_granted"`
}

// One SQLite read transaction, including across independently opened handles.
// BUSY/corrupt/ambiguous metadata refuses observation, never becomes idle/complete.
func (s *Store) ObserveBackupPolicySlot(id string) (BackupPolicySlotObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out BackupPolicySlotObservation
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return out, err
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return out, err
	}
	slot, err := decodePolicySlot(op)
	if err != nil {
		return out, err
	}
	key, _ := slot.Key()
	out = BackupPolicySlotObservation{Schema: 1, OperationID: id, SlotKey: key, Slot: slot, State: "unknown", Status: op.Status, Stage: "unknown", Reason: "unqualified_stage"}
	switch op.Stage {
	case BackupPolicyBootDisabled, BackupPolicyBootRestored, BackupPolicyCompleted, BackupPolicyMetadataResolved, BackupPolicySlotReserved, BackupPolicySlotUnknown, BackupPolicyWorkerClaimed, BackupPolicyStopRecorded, BackupPolicyCaptureLinked, BackupPolicyCaptureRecorded, BackupPolicyPowerRestored, BackupPolicyCheckpointPrepared, BackupPolicyPublicationVerifying, BackupPolicyPublicationRecorded:
		out.Stage = op.Stage
	}
	out.Owner, err = s.backupOwnerObservationLocked(slot.VMID)
	if err != nil {
		return out, err
	}
	var worker policyWorker
	err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &worker)
	if err != nil && err != sql.ErrNoRows {
		return out, err
	}
	if err == nil {
		out.Attempts = 1
		if worker.valid() && slotHash.MatchString(worker.Owner) {
			_, _, leaseErr := s.policyLeaseLocked(id, worker.Owner, time.Now().UTC())
			out.WorkerCurrent = leaseErr == nil
		}
	}
	var intent BackupPolicyCheckpointIntent
	err = s.policyAuditLocked(id, BackupPolicyCheckpointPrepared, &intent)
	if err != nil && err != sql.ErrNoRows {
		return out, err
	}
	if err == nil {
		ck, _ := BackupPolicyCheckpointKey(slot)
		if intent.Schema != 1 || intent.SlotOperationID != id || intent.Key != ck || intent.Slot != slot {
			return out, policySlotErr("observation checkpoint intent differs")
		}
		out.CheckpointPrepared = true
		vm, fence, e := s.backupVMAndFenceLocked(slot.VMID)
		if e != nil {
			return out, e
		}
		out.CheckpointOwnerMatches = fence == "" && backupSame(intent.Owner, vm)
	}
	var proof BackupPolicyPublicationProof
	err = s.policyAuditLocked(id, BackupPolicyPublicationRecorded, &proof)
	if err != nil && err != sql.ErrNoRows {
		return out, err
	}
	if err == nil {
		var attempt policyVerification
		if err = s.policyAuditLocked(id, BackupPolicyPublicationVerifying, &attempt); err != nil {
			return out, err
		}
		if !out.CheckpointPrepared {
			return out, policySlotErr("publication observation lacks checkpoint intent")
		}
		if err = validatePolicyPublication(proof, intent, attempt, time.Now().UTC()); err != nil {
			return out, err
		}
		out.Publication = &BackupPolicyPublicationSummary{SourceBindingSHA256: proof.SourceBindingSHA256, SnapshotSHA256: proof.SnapshotSHA256, TargetHost: proof.TargetHost, PublicationKeySHA256: proof.PublicationKeySHA256, CaptureOperationID: intent.CaptureID, CaptureSourceVersion: intent.Receipt.SourceVersion, CheckpointOwnerVersion: intent.Owner.Version, VMCapturedAt: proof.VMCapturedAt, SnapshotStartedAt: proof.SnapshotStartedAt, PublishedAt: proof.PublishedAt, VerifiedAt: proof.VerifiedAt, Historical: true}
	}
	var failure struct {
		Schema int    `json:"schema"`
		Reason string `json:"reason"`
	}
	err = s.policyAuditLocked(id, BackupPolicyVerificationFailed, &failure)
	if err != nil && err != sql.ErrNoRows {
		return out, err
	}
	if err == nil {
		if failure.Schema != 1 {
			return out, policySlotErr("unknown failure observation schema")
		}
		switch failure.Reason {
		case "source_identity", "open", "verify", "close", "lease_or_source_changed", "commit":
			out.FailureReason = failure.Reason
		default:
			return out, policySlotErr("unknown failure observation reason")
		}
	}
	switch {
	case op.Status == domain.OpSucceeded && op.Stage == BackupPolicyCompleted:
		if _, err = s.completedPolicyLocked(id); err != nil {
			return out, err
		}
		out.State, out.Reason, out.PolicyCompleted = "completed", "owned_slot_completed", true
	case op.Status == domain.OpResolved && op.Stage == BackupPolicyMetadataResolved:
		var resolution BackupPolicyMetadataResolution
		if err = s.policyAuditLocked(id, BackupPolicyMetadataResolved, &resolution); err != nil {
			return out, err
		}
		if resolution.Schema != 1 || resolution.Slot != slot || resolution.SlotOperationID != id || resolution.SlotKey != key || resolution.PolicyCompleted || resolution.VMFenceReleased || resolution.DataDeleted {
			return out, policySlotErr("resolution observation binding differs")
		}
		out.State, out.Reason = "resolved", "metadata_resolved"
	case op.Status == domain.OpBlocked:
		out.State, out.Reason = "blocked", "blocked_unknown"
	case op.Status == domain.OpPending && op.Stage == BackupPolicySlotReserved:
		out.State, out.Reason = "reserved", "metadata_reserved"
	case op.Status == domain.OpRunning && out.WorkerCurrent:
		out.State, out.Reason = "active", "journal_active"
	case op.Status == domain.OpRunning:
		out.Reason = "worker_not_current"
	default:
		out.Reason = "unsupported_status"
	}
	if out.Owner.VmID != slot.VMID || out.Owner.UUID != slot.VMUUID || out.Owner.NodeID != slot.SourceNode {
		out.State, out.Reason = "unknown", "owner_scope_changed"
	}
	if out.State == "active" && out.CheckpointPrepared && !out.CheckpointOwnerMatches {
		out.State, out.Reason = "unknown", "checkpoint_owner_changed"
	}
	out.ObservedAt = time.Now().UTC()
	out.Owner.ObservedAt = out.ObservedAt
	return out, nil
}
