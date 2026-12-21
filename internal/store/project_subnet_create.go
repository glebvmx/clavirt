package store

import (
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const projectSubnetDefinitionEvent = "project_subnet_definition"
const managedPostgreSQLChildPreimage = "managed_postgresql_child_preimage"

type ProjectSubnetDefinition struct {
	VM         domain.VmRecord `json:"vm"`
	DataDiskGB int             `json:"data_disk_gb"`
}

// BeginProjectSubnetDefinition records the physical UUID and generation before
// the first disk or libvirt effect. The receipt and dispatch CAS are atomic.
func (s *Store) BeginProjectSubnetDefinition(operationID string, definition ProjectSubnetDefinition) (domain.Operation, error) {
	var op domain.Operation
	if s.project == nil || definition.VM.VmID == "" || definition.VM.LibvirtUUID == "" || definition.VM.State != domain.VmStopped ||
		definition.VM.Version != 1 || definition.VM.ActiveGenerationID == "" || len(definition.VM.Volumes) != 0 || definition.DataDiskGB < 0 {
		return op, sgError(domain.CodeUsage, "invalid project subnet definition identity")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(operationID)
	if err != nil {
		return op, err
	}
	if op.OpType != domain.OpCreate || op.Status != domain.OpRunning || op.Stage != "storage_admit" || op.VmID != "" {
		return op, sgError(domain.CodeOCC, "project subnet create cannot dispatch from this stage")
	}
	lease, err := s.projectSubnetLeaseLocked(operationID)
	if err != nil {
		return op, err
	}
	if !lease.matchesVM(definition.VM) {
		return op, sgError(domain.CodeOwnership, "subnet create definition differs from the original lease")
	}
	if err := s.advanceProjectSchemaLocked(projectVPCRecoverySchemaVersion, true); err != nil {
		return op, err
	}
	if err := s.appendLiveAuditLocked(operationID, projectSubnetDefinitionEvent, definition); err != nil {
		return op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err := s.db.Exec(`UPDATE operations SET stage='host_provision',updated_at=? WHERE operation_id=?`, now, operationID); err != nil {
		return op, err
	}
	if err := s.sgCommitLocked(); err != nil {
		return op, err
	}
	op.Stage, op.UpdatedAt = "host_provision", now
	return op, nil
}

func (s *Store) ProjectSubnetDefinition(operationID string) (ProjectSubnetDefinition, bool, error) {
	if s.project == nil {
		return ProjectSubnetDefinition{}, false, sgError(domain.CodePolicyDeny, "project subnet journal required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.projectSubnetDefinitionLocked(operationID)
}

// RedispatchManagedPostgreSQLMember authorizes a single retry after the
// executor has proved that the original VM name, UUID and storage are absent.
func (s *Store) RedispatchManagedPostgreSQLMember(parentID, childID string, expectedUpdatedAt float64) (domain.Operation, error) {
	var child domain.Operation
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return child, err
	}
	defer s.db.Exec(`ROLLBACK`)
	parent, err := s.getOperationLocked(parentID)
	if err != nil {
		return child, err
	}
	child, err = s.getOperationLocked(childID)
	if err != nil {
		return child, err
	}
	if s.project == nil || parent.OpType != OpProjectManagedPostgreSQL || parent.Status != domain.OpRunning ||
		parent.Stage != managedPostgreSQLProvisioning || child.OpType != domain.OpCreate || child.VmID != "" ||
		child.Status != domain.OpBlocked || (child.Stage != "ambiguous_host_outcome" && child.Stage != "reconcile_unknown") ||
		child.UpdatedAt != expectedUpdatedAt ||
		(child.ClientToken != managedPostgreSQLChildToken(parent, "create-a") && child.ClientToken != managedPostgreSQLChildToken(parent, "create-b")) {
		return child, sgError(domain.CodeOCC, "original managed PostgreSQL member cannot redispatch")
	}
	definition, found, err := s.projectSubnetDefinitionLocked(childID)
	if err != nil {
		return child, err
	}
	if !found || !definition.VM.DataProtected || definition.DataDiskGB < 1 {
		return child, sgError(domain.CodeOwnership, "original managed PostgreSQL definition unavailable")
	}
	var retries int
	if err := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event=?`, childID, managedPostgreSQLChildPreimage).Scan(&retries); err != nil {
		return child, err
	}
	if retries != 0 {
		return child, sgError(domain.CodeConflict, "original managed PostgreSQL member already redispatched")
	}
	if err := s.appendLiveAuditLocked(childID, managedPostgreSQLChildPreimage, map[string]string{
		"original_vm_id": definition.VM.VmID, "original_uuid": definition.VM.LibvirtUUID, "proof": "name_uuid_storage_absent",
	}); err != nil {
		return child, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err := s.db.Exec(`UPDATE operations SET status=?,stage='host_provision',updated_at=?,error_code=NULL,error_message=NULL WHERE operation_id=?`,
		domain.OpRunning, now, childID); err != nil {
		return child, err
	}
	if err := s.sgCommitLocked(); err != nil {
		return child, err
	}
	child.Status, child.Stage, child.UpdatedAt = domain.OpRunning, "host_provision", now
	child.ErrorCode, child.ErrorMessage = "", ""
	return child, nil
}

func (s *Store) projectSubnetDefinitionLocked(operationID string) (ProjectSubnetDefinition, bool, error) {
	var definition ProjectSubnetDefinition
	var raw string
	var count int
	if err := s.db.QueryRow(`SELECT count(*),coalesce(min(payload),'') FROM operation_audit WHERE operation_id=? AND event=?`,
		operationID, projectSubnetDefinitionEvent).Scan(&count, &raw); err != nil {
		return definition, false, err
	}
	if count == 0 {
		return definition, false, nil
	}
	if count != 1 || json.Unmarshal([]byte(raw), &definition) != nil {
		return definition, false, sgError(domain.CodeUnknownState, "subnet definition journal has diverged")
	}
	return definition, true, nil
}
