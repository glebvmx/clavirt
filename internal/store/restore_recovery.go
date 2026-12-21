package store

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"path/filepath"
	"strings"
)

const RestoreRecoveryBound = "restore_recovery_bound"
const RestoreRecoveryPlanEvent = "restore_recovery_plan"

// Server-selected execution location, not native readiness or writer authority.
// The independent archive must be verified against CapturedSource/Archive;
// historical receipt paths and source identity are never rewritten for a copy.
type RestoreRecoveryDestination struct {
	NodeID           string `json:"node_id"`
	HostUUID         string `json:"host_uuid"`
	Pool             string `json:"pool"`
	Root             string `json:"root"`
	ArchiveDirectory string `json:"archive_directory"`
}

func (d RestoreRecoveryDestination) validate(b RestoreBinding) error {
	return d.ValidateTarget(b.CurrentOwner.SourceVM.NodeID, b.CurrentOwner.HostUUID)
}

// ValidateTarget checks server configuration without a fabricated VM snapshot.
func (d RestoreRecoveryDestination) ValidateTarget(ownerNode, ownerHost string) error {
	if !migrationComponent.MatchString(d.NodeID) || !migrationComponent.MatchString(d.Pool) || !backupUUID.MatchString(d.HostUUID) || d.HostUUID == "00000000-0000-0000-0000-000000000000" || d.NodeID == ownerNode || d.HostUUID == ownerHost {
		return restoreError("recovery requires an explicit different target node and host")
	}
	for _, p := range []string{d.Root, d.ArchiveDirectory} {
		if len(p) > 4096 || strings.ContainsRune(p, 0) || !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return restoreError("recovery target/archive path is not canonical")
		}
	}
	if restorePathsOverlap(d.Root, d.ArchiveDirectory) {
		return restoreError("recovery target overlaps independent archive")
	}
	return nil
}

type RestoreRecoveryPlan struct {
	Schema        int                        `json:"schema"`
	OperationID   string                     `json:"operation_id"`
	BindingSHA256 string                     `json:"binding_sha256"`
	Destination   RestoreRecoveryDestination `json:"destination"`
}

func restoreRecoveryBindingHash(b RestoreBinding) string {
	raw, _ := json.Marshal(b)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func recoveryRestoreIntent(vmID string, version int, backupID string, d *RestoreRecoveryDestination) string {
	if d == nil {
		return restoreIntent(vmID, version, backupID)
	}
	raw, _ := json.Marshal(struct {
		VMID     string                     `json:"vm_id"`
		Version  int                        `json:"expected_version"`
		BackupID string                     `json:"backup_operation_id"`
		Recovery RestoreRecoveryDestination `json:"recovery_destination"`
	}{vmID, version, backupID, *d})
	return string(raw)
}
func (p RestoreRecoveryPlan) Validate(id string, b RestoreBinding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	if p.Schema != 1 || p.OperationID != id || p.BindingSHA256 != restoreRecoveryBindingHash(b) {
		return restoreError("recovery plan differs from original archive/current owner binding")
	}
	return p.Destination.validate(b)
}

// AdmitColdRecovery atomically persists the original archive/current owner,
// distinct target/copy location, immutable intent and original owner's VM fence.
// It starts BLOCKED in a distinct stage, deliberately inaccessible to legacy
// same-owner workers. No public/runtime wiring or host/filesystem effect exists.
func (s *Store) AdmitColdRecovery(token, vmID string, version int, backupID, ownerNode, ownerHost string, d RestoreRecoveryDestination) (domain.Operation, RestoreBinding, bool, error) {
	return s.admitColdRestore(token, vmID, version, backupID, ownerNode, ownerHost, &d)
}
func (s *Store) restoreRecoveryPlanLocked(id string) (RestoreRecoveryPlan, error) {
	var p RestoreRecoveryPlan
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreRecoveryPlanEvent).Scan(&raw); err != nil {
		return p, err
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return p, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return p, err
	}
	if err = p.Validate(id, b); err != nil {
		return p, err
	}
	op, err := s.getOperationLocked(id)
	if err != nil {
		return p, err
	}
	v := b.CurrentOwner.SourceVM
	if op.OpType != domain.OpColdRestore || op.VmID != v.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != v.Version || op.Payload != recoveryRestoreIntent(v.VmID, v.Version, b.BackupOperationID, &p.Destination) {
		return p, restoreError("recovery plan and immutable operation intent differ")
	}
	return p, nil
}
func (s *Store) RestoreRecoveryPlan(id string) (RestoreRecoveryPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreRecoveryPlanLocked(id)
}

// CheckRecoveryPlan checks only the durable blocked plan/fence, never native
// readiness, a cold boot fence, CP writer authority or permission to define.
func (s *Store) CheckRecoveryPlan(id string, want RestoreRecoveryPlan) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	return s.checkRecoveryPlanLocked(id, want)
}
func (s *Store) checkRecoveryPlanLocked(id string, want RestoreRecoveryPlan) error {
	if err := s.checkRecoveryOwnerLocked(id, want, domain.OpBlocked, RestoreRecoveryBound); err != nil {
		return err
	}
	return s.checkRecoveryRetainedReadyLocked(id)
}
func (s *Store) checkRecoveryOwnerLocked(id string, want RestoreRecoveryPlan, status domain.OpStatus, stage string) error {
	actual, err := s.restoreRecoveryPlanLocked(id)
	if err != nil {
		return err
	}
	if !backupSame(actual, want) {
		return restoreError("recovery destination cannot be repinned")
	}
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	if op.Status != status || op.Stage != stage {
		return restoreError("not a blocked recovery plan")
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return err
	}
	captured, receipt, err := s.completedRestoreArchiveLocked(b.BackupOperationID)
	if err != nil {
		return err
	}
	if !backupSame(captured, b.CapturedSource) || !backupSame(receipt, b.Archive) {
		return restoreError("recovery archive identity changed")
	}
	return s.checkBackupVMLocked(b.CurrentOwner, id)
}

func RestoreRecoveryPlanSHA256(p RestoreRecoveryPlan) string {
	raw, _ := json.Marshal(p)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
