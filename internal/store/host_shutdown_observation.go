package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// ObserveHostShutdownStop commits only a metadata observation. The caller
// holds the project network lock and supplies an independently verified cold
// proof. This method never dispatches a libvirt operation.
func (s *Store) ObserveHostShutdownStop(checkpoint HostShutdownCheckpoint, before domain.VmRecord, observed domain.HostShutdownDomainProof, currentBoot string) (domain.Operation, error) {
	var result domain.Operation
	if s.project == nil || currentBoot == "" || currentBoot == checkpoint.BootID || checkpoint.Finished() || !checkpoint.valid() || checkpoint.HostUUID != s.project.HostUUID || checkpoint.Authority != s.project.Authority() || before.State != domain.VmActive {
		return result, fmt.Errorf("cold host shutdown authority differs")
	}
	matchedVM, matchedProof := false, false
	for _, vm := range checkpoint.VMs {
		if vm.VmID == before.VmID && reflect.DeepEqual(vm, before) {
			matchedVM = true
		}
	}
	for _, proof := range checkpoint.Proofs {
		if observed.BootID != currentBoot {
			return result, fmt.Errorf("cold host proof boot identity differs")
		}
		proof = proof.ForBoot(observed)
		originalBoot := observed.BootID
		observed.BootID = checkpoint.BootID
		if proof.VMID == before.VmID && reflect.DeepEqual(proof, observed) {
			matchedProof = true
		}
		observed.BootID = originalBoot
	}
	if !matchedVM || !matchedProof {
		return result, fmt.Errorf("cold host shutdown proof differs from checkpoint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return result, err
	}
	defer s.db.Exec(`ROLLBACK`)
	var raw, schema string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownCheckpointKey).Scan(&raw); err != nil {
		return result, err
	}
	original, err := json.Marshal(checkpoint)
	if err != nil || raw != string(original) {
		return result, fmt.Errorf("host shutdown checkpoint changed")
	}
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&schema); err != nil || schema != fmt.Sprint(checkpoint.schemaVersion()) {
		return result, fmt.Errorf("host shutdown schema fence changed")
	}
	var busy int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE op_type=? AND status IN ('pending','running','blocked')`, OpProjectNetwork).Scan(&busy); err != nil || busy != 0 {
		return result, fmt.Errorf("project network requires reconciliation")
	}
	token := domain.HostShutdownOperationToken(checkpoint.Authority, checkpoint.OperationScope(), before.VmID, "stop")
	payload, err := json.Marshal(map[string]any{"expected_version": before.Version})
	if err != nil {
		return result, err
	}
	operation, err := s.getOperationByClientTokenLocked(token)
	found := err == nil
	var missing *policy.Error
	if err != nil && (!errors.As(err, &missing) || missing.Code != domain.CodeNotFound) {
		return result, err
	}
	current, err := s.getVMLocked(before.VmID)
	if err != nil {
		return result, err
	}
	var fence sql.NullString
	if err := s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=?`, before.VmID).Scan(&fence); err != nil {
		return result, err
	}
	var failedStop *domain.Operation
	if found && operation.Status == domain.OpFailed {
		if err := matchExistingOp(operation, domain.OpStop, before.VmID, string(payload)); err != nil {
			return result, err
		}
		_, bound, err := s.powerBindingLocked(operation.OperationID)
		if err != nil || bound || fence.String != "" || operation.ExpectedVmVersion == nil || *operation.ExpectedVmVersion != before.Version {
			return result, fmt.Errorf("failed original stop may have been dispatched")
		}
		failed := operation
		failedStop = &failed
		token = domain.HostShutdownOperationToken(checkpoint.Authority, checkpoint.OperationScope(), before.VmID, "observe")
		operation, err = s.getOperationByClientTokenLocked(token)
		found = err == nil
		if err != nil && (!errors.As(err, &missing) || missing.Code != domain.CodeNotFound) {
			return result, err
		}
		if found && operation.Status != domain.OpSucceeded {
			return result, fmt.Errorf("original cold observation requires reconciliation")
		}
	}
	expectedStopped := before
	expectedStopped.State = domain.VmStopped
	expectedStopped.Version++
	if found && operation.Status == domain.OpSucceeded && reflect.DeepEqual(current, expectedStopped) {
		if fence.Valid && fence.String != "" {
			return result, fmt.Errorf("VM is fenced by another operation")
		}
		if err := matchExistingOp(operation, domain.OpStop, before.VmID, string(payload)); err != nil {
			return result, err
		}
		return operation, nil
	}
	if !reflect.DeepEqual(current, before) {
		return result, fmt.Errorf("VM changed before cold stop observation")
	}
	if found {
		if err := matchExistingOp(operation, domain.OpStop, before.VmID, string(payload)); err != nil {
			return result, err
		}
		if operation.ExpectedVmVersion == nil || *operation.ExpectedVmVersion != before.Version {
			return result, fmt.Errorf("original stop version differs")
		}
		if err := validateColdHostStop(operation, fence.String); err != nil {
			return result, err
		}
		if fence.String != "" {
			binding, exists, err := s.powerBindingLocked(operation.OperationID)
			want := PowerNodeBinding{NodeID: before.NodeID, HostUUID: checkpoint.HostUUID, LibvirtUUID: before.LibvirtUUID, Name: before.Name}
			if before.NodeID == "" && before.SubnetID == "" {
				want.HostUUID = ""
			}
			if err != nil || !exists || binding != want {
				return result, fmt.Errorf("original stop power binding differs")
			}
		}
	} else if fence.Valid && fence.String != "" {
		return result, fmt.Errorf("VM is fenced by another operation")
	}
	var competitors int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE vm_id=? AND status IN ('pending','running','blocked') AND operation_id<>?`, before.VmID, operation.OperationID).Scan(&competitors); err != nil || competitors != 0 {
		return result, fmt.Errorf("another VM operation requires reconciliation")
	}
	prior := operation
	if failedStop != nil {
		prior = *failedStop
	}
	operation, err = s.recordColdStopLocked(checkpoint, before, current, observed, currentBoot, token, string(payload), operation, prior, fence.String)
	if err != nil {
		return result, err
	}
	if err := s.sgCommitLocked(); err != nil {
		return result, err
	}
	return operation, nil
}

// recordColdStopLocked is also used when carrying a previously confirmed
// stop forward. In that case the VM keeps its already stopped version.
func (s *Store) recordColdStopLocked(checkpoint HostShutdownCheckpoint, before, current domain.VmRecord, observed domain.HostShutdownDomainProof, currentBoot, token, payload string, operation, prior domain.Operation, fence string) (domain.Operation, error) {
	var result domain.Operation
	var err error
	found := operation.OperationID != ""
	now := float64(time.Now().UnixNano()) / 1e9
	if !found {
		operation = domain.Operation{OperationID: fmt.Sprintf("op-%d", time.Now().UnixNano()), OpType: domain.OpStop, VmID: before.VmID, ExpectedVmVersion: &before.Version, ClientToken: token, Payload: string(payload), CreatedAt: now}
		_, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token) VALUES(?,?,?,?,?,?,?,?,?,?)`, operation.OperationID, operation.OpType, operation.VmID, domain.OpSucceeded, "host_shutdown_cold_observed", now, now, before.Version, string(payload), token)
	} else {
		_, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=NULL,error_message=NULL,updated_at=? WHERE operation_id=? AND status=? AND stage=?`, domain.OpSucceeded, "host_shutdown_cold_observed", now, operation.OperationID, operation.Status, operation.Stage)
	}
	if err != nil {
		return result, err
	}
	if !found {
		if err := s.appendLiveAuditLocked(operation.OperationID, "project_admission", map[string]string{"project_id": s.project.ID, "authority_sha256": checkpoint.Authority, "actor": "host_shutdown"}); err != nil {
			return result, err
		}
	}
	updated, err := s.db.Exec(`UPDATE vms SET state=?,version=?,fencing_op_id=NULL WHERE vm_id=? AND version=? AND COALESCE(fencing_op_id,'')=?`, domain.VmStopped, before.Version+1, before.VmID, current.Version, fence)
	if err != nil {
		return result, err
	}
	if count, err := updated.RowsAffected(); err != nil || count != 1 {
		return result, fmt.Errorf("cold stop VM compare-and-swap failed")
	}
	if err := s.appendLiveAuditLocked(operation.OperationID, "host_shutdown_cold_observed", map[string]any{"previous_operation_id": prior.OperationID, "previous_status": prior.Status, "previous_stage": prior.Stage, "previous_error_code": prior.ErrorCode, "previous_error_message": prior.ErrorMessage, "previous_boot_id": checkpoint.BootID, "boot_id": currentBoot, "proof": observed}); err != nil {
		return result, err
	}
	operation.Status, operation.Stage, operation.UpdatedAt = domain.OpSucceeded, "host_shutdown_cold_observed", now
	operation.ErrorCode, operation.ErrorMessage = "", ""
	return operation, nil
}

func validateColdHostStop(op domain.Operation, fence string) error {
	if fence != "" && fence != op.OperationID {
		return fmt.Errorf("VM is fenced by another operation")
	}
	switch op.Status {
	case domain.OpPending:
		if op.Stage == "stop" && fence == "" {
			return nil
		}
	case domain.OpRunning:
		if (op.Stage == "host_stop" || op.Stage == "host_confirm_shutoff") && fence == op.OperationID {
			return nil
		}
	case domain.OpBlocked:
		if (op.Stage == "ambiguous_host_outcome" || op.Stage == "reconcile_unknown") && fence == op.OperationID {
			return nil
		}
	}
	return fmt.Errorf("original stop outcome requires manual reconciliation")
}
