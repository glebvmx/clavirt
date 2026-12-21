package store

import (
	"database/sql"
	"encoding/json"

	"github.com/glebvmx/clavirt/internal/domain"
)

const projectPortBindingEvent = "project_subnet_live_port"

type projectPortBinding struct {
	UUID       string `json:"uuid"`
	Generation string `json:"generation"`
	SubnetID   string `json:"subnet_id"`
	IPv4       string `json:"ipv4"`
	MAC        string `json:"mac"`
	Device     string `json:"device"`
}

func projectPortIdentity(vm domain.VmRecord, device string) projectPortBinding {
	return projectPortBinding{
		UUID: vm.LibvirtUUID, Generation: vm.ActiveGenerationID, SubnetID: vm.SubnetID,
		IPv4: vm.IP, MAC: vm.Mac, Device: device,
	}
}

// RecordProjectPortStart records the native TAP before the owning start can
// finish. The original claim and successful start are the authority to read it.
func (s *Store) RecordProjectPortStart(vm domain.VmRecord, device string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil || vm.SubnetID == "" || vm.LibvirtUUID == "" || vm.ActiveGenerationID == "" || device == "" {
		return sgError(domain.CodeOwnership, "project TAP identity is unavailable")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	var fence sql.NullString
	if err := s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=? AND version=?`, vm.VmID, vm.Version).Scan(&fence); err != nil {
		return err
	}
	if !fence.Valid {
		return sgError(domain.CodeConflict, "project TAP start fence is unavailable")
	}
	op, err := s.getOperationLocked(fence.String)
	if err != nil {
		return err
	}
	if op.OpType != domain.OpStart || op.Status != domain.OpRunning || op.VmID != vm.VmID ||
		op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version {
		return sgError(domain.CodeConflict, "project TAP identity does not match its original start")
	}
	receipt := projectPortIdentity(vm, device)
	previous, err := s.readProjectPortBindingLocked(op.OperationID)
	if err == nil {
		if previous != receipt {
			return sgError(domain.CodeOwnership, "native TAP changed during the original start")
		}
	} else {
		if err != sql.ErrNoRows {
			return err
		}
		if err := s.appendLiveAuditLocked(op.OperationID, projectPortBindingEvent, receipt); err != nil {
			return err
		}
	}
	_, err = s.db.Exec(`COMMIT`)
	return err
}

func (s *Store) LastProjectPortStart(vm domain.VmRecord) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil || vm.State != domain.VmActive || vm.SubnetID == "" {
		return "", sgError(domain.CodeOwnership, "project subnet VM authority is unavailable")
	}
	var opID string
	err := s.db.QueryRow(`SELECT operation_id FROM operations WHERE vm_id=? AND op_type=? AND status=?
ORDER BY created_at DESC, operation_id DESC LIMIT 1`, vm.VmID, domain.OpStart, domain.OpSucceeded).Scan(&opID)
	if err != nil {
		return "", err
	}
	receipt, err := s.readProjectPortBindingLocked(opID)
	if err != nil {
		return "", err
	}
	if receipt.Device == "" || receipt != projectPortIdentity(vm, receipt.Device) {
		return "", sgError(domain.CodeOwnership, "last successful project TAP start differs")
	}
	return receipt.Device, nil
}

func (s *Store) readProjectPortBindingLocked(opID string) (projectPortBinding, error) {
	var receipt projectPortBinding
	var payload string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, opID, projectPortBindingEvent).Scan(&payload); err != nil {
		return receipt, err
	}
	err := json.Unmarshal([]byte(payload), &receipt)
	return receipt, err
}
