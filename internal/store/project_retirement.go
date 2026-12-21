package store

import (
	"database/sql"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Retirement is independent of the existing project network/PG history. Preserve
// that history's version while preventing older quota calculations from opening
// the journal after the first retirement intent.
const projectRetirementLegacySchemaVersion = 14
const projectRetirementSchemaVersion = 15
const projectGrowDiskSchemaVersion = 16
const projectGrowDataDiskSchemaVersion = 17

var retirementSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Store) fenceProjectRetirementSchemaLocked() error {
	if err := s.rememberProjectBaseSchemaLocked(); err != nil {
		return err
	}
	return s.advanceProjectSchemaLocked(projectRetirementLegacySchemaVersion, false)
}

// Retirement and disk growth preserve the network/PG schema before advancing
// their own version. With an active TLS profile the effective version is in
// project_tls_base_schema, and schema_version remains at the downgrade fence.
func (s *Store) rememberProjectBaseSchemaLocked() error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO schema_meta(key,value)
		SELECT 'project_base_schema',value FROM schema_meta WHERE key IN ('schema_version',?)
		ORDER BY key=? DESC LIMIT 1`, projectTLSBaseSchemaKey, projectTLSBaseSchemaKey)
	return err
}

func (s *Store) advanceProjectSchemaLocked(version int, advanceBase bool) error {
	var marked int
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&marked); err != nil {
		return err
	}
	if isHostShutdownSchema(marked) {
		base, err := s.schemaUnderProjectTLSLocked(marked)
		if err != nil || version > base {
			return sgError(domain.CodeUnknownState, "project schema cannot change during host shutdown")
		}
		return nil
	}
	if marked == projectPortRecoverySchemaVersion {
		return sgError(domain.CodeConflict, "project port recovery must be resolved before changing schema")
	}
	_, err := s.db.Exec(`UPDATE schema_meta SET value=?
		WHERE (key=? OR (key='schema_version' AND CAST(value AS INTEGER)<>?) OR (? AND key='project_base_schema'))
		AND CAST(value AS INTEGER)<?`, version, projectTLSBaseSchemaKey, projectTLSProfileSchemaVersion, advanceBase, version)
	return err
}

func (s *Store) projectBaseSchemaLocked(found int) (int, error) {
	var base int
	err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='project_base_schema'`).Scan(&base)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	var hasRetirement, hasGrowth, hasDataGrowth bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM operations WHERE op_type=?),
		EXISTS(SELECT 1 FROM operations WHERE op_type=?),
		EXISTS(SELECT 1 FROM operations WHERE op_type=? AND json_extract(payload,'$.data')=1)`,
		domain.OpRetire, domain.OpGrowDisk, domain.OpGrowDisk).Scan(&hasRetirement, &hasGrowth, &hasDataGrowth); err != nil {
		return 0, err
	}
	if found == projectRetiredDataGCSchemaVersion {
		var enrolled bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM operations WHERE op_type='retire' AND status='succeeded' AND json_extract(payload,'$.retirement_contract')=?)`, domain.RetiredDataGCContract).Scan(&enrolled); err != nil {
			return 0, err
		}
		if base >= projectSchemaVersion && base <= projectManagedPostgreSQLChildrenSchemaVersion && enrolled {
			return base, nil
		}
		return 0, sgError(domain.CodeUnknownState, "retired DATA history/schema mismatch")
	}
	if hasGrowth != (found >= projectGrowDiskSchemaVersion) || hasDataGrowth != (found == projectGrowDataDiskSchemaVersion) {
		return 0, sgError(domain.CodeUnknownState, "disk grow history/schema mismatch")
	}
	if (hasGrowth || ((found == projectRetirementLegacySchemaVersion || found == projectRetirementSchemaVersion) && hasRetirement)) && base >= projectSchemaVersion && base <= projectManagedPostgreSQLChildrenSchemaVersion {
		return base, nil
	}
	if found < projectRetirementLegacySchemaVersion && !hasRetirement && err == sql.ErrNoRows {
		return found, nil
	}
	return 0, sgError(domain.CodeUnknownState, "project retirement history/schema mismatch")
}

func (s *Store) checkRetirementClaimLocked(vmID, opID string) error {
	op, err := s.getOperationLocked(opID)
	if err != nil || (op.OpType != domain.OpRetire && op.OpType != domain.OpRestore) {
		return err
	}
	vm, err := s.getVMLocked(vmID)
	if err != nil {
		return err
	}
	if op.VmID != vmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version {
		return sgError(domain.CodeOwnership, "retirement operation is bound to another VM")
	}
	if op.OpType == domain.OpRetire {
		if err := policy.AssertRetirementSource(vm); err != nil {
			return err
		}
		if vm.State == domain.VmQuarantined {
			var matches int
			err := s.db.QueryRow(`SELECT count(*) FROM operations
				WHERE vm_id=? AND op_type=? AND status=? AND expected_vm_version=?`,
				vm.VmID, domain.OpQuarantine, domain.OpSucceeded, vm.Version-1).Scan(&matches)
			if err != nil {
				return err
			}
			if matches != 1 {
				return sgError(domain.CodeOwnership, "original legacy quarantine operation unverified")
			}
		}
		if err := policy.AssertRetirementData(vm); err != nil {
			return err
		}
		createToken, err := s.projectCreatedCapacityLocked(vm, true)
		if err != nil {
			return err
		}
		_, err = s.checkRetirementServiceRefsLocked(vm, createToken)
		return err
	}
	if vm.RetainDataRetirement {
		if vm.State != domain.VmQuarantined {
			return sgError(domain.CodeConflict, "retired VM cannot be restored")
		}
		usage, err := s.projectUsageLocked()
		if err != nil {
			return err
		}
		p := s.project
		if usage.VMs >= p.MaxVMs || int64(vm.VCPUs) > p.MaxCPU-usage.CPU || int64(vm.MemoryMB) > p.MaxMemory-usage.Memory {
			return sgError(domain.CodePolicyDeny, "project has insufficient capacity to restore VM")
		}
	}
	return nil
}

// ProjectRetirementRetention holds both disk classes for the DATA window when
// a managed PostgreSQL retirement receipt released the stopped member.
func (s *Store) ProjectRetirementRetention(vm domain.VmRecord, retention domain.RetirementRetention) (domain.RetirementRetention, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	createToken, err := s.projectCreatedCapacityLocked(vm, true)
	if err != nil {
		return retention, err
	}
	sharedDeadline, err := s.checkRetirementServiceRefsLocked(vm, createToken)
	if err == nil && sharedDeadline {
		retention.OSSeconds = retention.DataSeconds
	}
	return retention, err
}

func (s *Store) checkRetirementServiceRefsLocked(vm domain.VmRecord, createToken string) (bool, error) {
	networks, err := s.projectNetworksLocked()
	if err != nil {
		return false, err
	}
	for _, nw := range networks {
		for _, rule := range nw.EgressResources {
			for _, id := range slices.Concat(rule.VMIDs, rule.PeerVMIDs) {
				if id == vm.VmID {
					return false, sgError(domain.CodeConflict, "remove egress group membership before retirement")
				}
			}
		}
		for _, balancer := range nw.ALBs {
			if balancer.Spec.ProxyVMID == vm.VmID || projectALBSelectsVM(balancer.Spec, vm.VmID) {
				return false, sgError(domain.CodeConflict, "load balancer still references VM")
			}
		}
		for _, pg := range nw.PostgreSQL {
			if pg.usesVM(vm.VmID) {
				return false, sgError(domain.CodeConflict, "PostgreSQL still references VM")
			}
		}
	}
	// The managed create intent owns its children during provisioning and after
	// publication. A committed deletion of that same cluster can release them.
	rows, err := s.db.Query(`SELECT operation_id,client_token,status,stage FROM operations WHERE op_type=?`, OpProjectManagedPostgreSQL)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var owner domain.Operation
	for rows.Next() {
		var parent domain.Operation
		if err := rows.Scan(&parent.OperationID, &parent.ClientToken, &parent.Status, &parent.Stage); err != nil {
			return false, err
		}
		for _, member := range s.managedPostgreSQLMemberIntents(parent) {
			if member.CreateToken != createToken {
				continue
			}
			if owner.OperationID != "" {
				return false, sgError(domain.CodeUnknownState, "multiple managed PostgreSQL owners")
			}
			owner = parent
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	if owner.OperationID == "" {
		return false, nil
	}
	released, sharedDeadline, err := s.managedPostgreSQLMemberReleasedLocked(owner, vm.VmID)
	if err != nil {
		return false, err
	}
	if !released {
		return false, sgError(domain.CodeConflict, "managed PostgreSQL owns VM")
	}
	return sharedDeadline, nil
}

func (s *Store) managedPostgreSQLMemberReleasedLocked(owner domain.Operation, vmID string) (bool, bool, error) {
	if owner.Status != domain.OpSucceeded || owner.Stage != managedPostgreSQLReady {
		return false, false, nil
	}
	rows, err := s.db.Query(`SELECT o.payload,a.payload FROM operations o JOIN operation_audit a
		ON a.operation_id=o.operation_id
		WHERE o.op_type=? AND o.status='succeeded' AND o.stage=? AND a.event=?
		AND ((json_extract(o.payload,'$.postgresql.managed_delete')=1
			AND json_extract(o.payload,'$.postgresql.delete')=1)
			OR json_array_length(o.payload,'$.postgresql.retire_vms') > 0)`,
		OpProjectNetwork, networkApplied, networkPlanEvent)
	if err != nil {
		return false, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var requestJSON, planJSON string
		if err := rows.Scan(&requestJSON, &planJSON); err != nil {
			return false, false, err
		}
		var request ProjectNetworkRequest
		var plan ProjectNetworkPlan
		if json.Unmarshal([]byte(requestJSON), &request) != nil ||
			json.Unmarshal([]byte(planJSON), &plan) != nil || request.PostgreSQL == nil ||
			plan.Before == nil || plan.After == nil || request.ID != plan.Before.ID || request.ID != plan.After.ID {
			return false, false, sgError(domain.CodeUnknownState, "invalid managed PostgreSQL deletion receipt")
		}
		for _, pg := range plan.Before.PostgreSQL {
			if pg.ID != request.PostgreSQL.ID || pg.ManagedOperationID != owner.OperationID || !pg.usesVM(vmID) {
				continue
			}
			if len(request.PostgreSQL.RetireVMs) != 0 {
				if !slices.Equal(request.PostgreSQL.RetireVMs, plan.PostgreSQLRetireVMs) ||
					!slices.Contains(request.PostgreSQL.RetireVMs, vmID) {
					continue
				}
				for _, remaining := range plan.After.PostgreSQL {
					if remaining.ID == pg.ID && remaining.usesVM(vmID) {
						return false, false, sgError(domain.CodeUnknownState, "managed PostgreSQL retirement retains VM")
					}
				}
				return true, true, nil
			}
			if pg.ManagedProtection != "disabled" {
				return false, false, sgError(domain.CodeUnknownState, "managed PostgreSQL deletion receipt lacks prior approval")
			}
			for _, remaining := range plan.After.PostgreSQL {
				if remaining.ID == pg.ID {
					return false, false, sgError(domain.CodeUnknownState, "managed PostgreSQL deletion receipt retains cluster")
				}
			}
			return true, false, nil
		}
	}
	return false, false, rows.Err()
}

// ClaimRetiredGCRecovery atomically reclaims an observed original GC and
// preserves its prior failure in the audit journal before any new host effect.
func (s *Store) ClaimRetiredGCRecovery(observed domain.VmRecord, original domain.Operation) (domain.Operation, error) {
	return s.claimRetiredGCRecovery(observed, original, nil)
}

func (s *Store) claimRetiredGCRecovery(observed domain.VmRecord, original domain.Operation, reseal func(domain.VmRecord, domain.Operation) error) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return original, err
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	op, err := s.getOperationLocked(original.OperationID)
	if err != nil {
		return op, err
	}
	vm, err := s.getVMLocked(observed.VmID)
	if err != nil {
		return op, err
	}
	if s.project == nil || op.OpType != domain.OpGC || op.VmID != vm.VmID ||
		op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != vm.Version ||
		vm.Version != observed.Version || vm.LibvirtUUID != observed.LibvirtUUID ||
		vm.State != domain.VmQuarantined || !vm.RetainDataRetirement ||
		vm.RetainDataInventorySHA256 != observed.RetainDataInventorySHA256 ||
		vm.RetainedDataSHA256 != observed.RetainedDataSHA256 ||
		op.Status != original.Status || op.Stage != original.Stage {
		return op, sgError(domain.CodeOCC, "GC recovery preimage changed")
	}
	var fence sql.NullString
	if err = s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=?`, vm.VmID).Scan(&fence); err != nil {
		return op, err
	}
	switch {
	case op.Status == domain.OpFailed && op.Stage == "failed" && !fence.Valid:
	case op.Status == domain.OpBlocked && op.Stage == "ambiguous_host_outcome" && fence.String == op.OperationID:
	case op.Status == domain.OpBlocked && op.Stage == "reconcile_unknown" && (!fence.Valid || fence.String == op.OperationID):
	default:
		return op, sgError(domain.CodeConflict, "GC recovery status or fence differs")
	}
	if err = s.appendLiveAuditLocked(op.OperationID, "retired_gc_resume", map[string]any{
		"status": op.Status, "stage": op.Stage, "error_code": op.ErrorCode, "error_message": op.ErrorMessage,
		"vm_id": vm.VmID, "vm_version": vm.Version, "libvirt_uuid": vm.LibvirtUUID,
		"inventory_sha256": vm.RetainDataInventorySHA256, "data_sha256": vm.RetainedDataSHA256,
	}); err != nil {
		return op, err
	}
	if reseal != nil {
		if err = reseal(vm, op); err != nil {
			return op, err
		}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage='gc_erase',updated_at=? WHERE operation_id=?`,
		domain.OpRunning, now, op.OperationID); err != nil {
		return op, err
	}
	if err = s.claimVMOpLocked(vm.VmID, op.OperationID, vm.Version, nil); err != nil {
		return op, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return op, err
	}
	op.Status, op.Stage, op.UpdatedAt = domain.OpRunning, "gc_erase", now
	return op, nil
}

func (s *Store) checkRetirementCompletionLocked(next domain.VmRecord, op domain.Operation) error {
	prior, err := s.getVMLocked(next.VmID)
	if err != nil {
		return err
	}
	if !prior.RetainDataRetirement && !next.RetainDataRetirement && op.OpType != domain.OpRetire {
		return nil
	}
	switch op.OpType {
	case domain.OpHoldRetiredData, domain.OpReleaseRetiredData, domain.OpCollectRetiredData:
		return s.checkRetiredDataChangeLocked(prior, next, op)
	}
	if next.DataProtected != prior.DataProtected || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != prior.Version || op.VmID != next.VmID || prior.LibvirtUUID != next.LibvirtUUID {
		return sgError(domain.CodeOwnership, "retirement must preserve VM identity and DATA protection")
	}
	valid := false
	switch op.OpType {
	case domain.OpRetire:
		sourceOK := prior.State == domain.VmStopped
		if prior.State == domain.VmQuarantined {
			sourceOK = prior.QuarantineStartedAt != nil && next.QuarantineStartedAt != nil &&
				*prior.QuarantineStartedAt == *next.QuarantineStartedAt &&
				next.RetirementRetention != nil && *next.RetirementRetention == domain.DefaultRetirementRetention()
		}
		valid = !prior.RetainDataRetirement && next.RetainDataRetirement && sourceOK &&
			next.State == domain.VmQuarantined && next.QuarantineStartedAt != nil &&
			next.RetainDataRetirementVersion == prior.Version && retirementSHA256.MatchString(next.RetainDataInventorySHA256) &&
			retirementSHA256.MatchString(next.RetainedDataSHA256)
		if next.RetirementRetention != nil {
			valid = valid && next.RetirementRetention.Valid()
		}
	case domain.OpRestore:
		if len(next.RetiredData) != 0 {
			return sgError(domain.CodeConflict, "restored VM cannot retain a collection schedule")
		}
		valid = prior.RetainDataRetirement && !next.RetainDataRetirement && prior.State == domain.VmQuarantined &&
			next.State == domain.VmStopped && next.QuarantineStartedAt == nil && next.RetainDataRetirementVersion == 0 &&
			next.RetainDataInventorySHA256 == "" && next.RetainedDataSHA256 == ""
		valid = valid && next.RetirementRetention == nil
	case domain.OpGC:
		valid = prior.RetainDataRetirement && next.RetainDataRetirement && prior.State == domain.VmQuarantined &&
			next.State == domain.VmDestroyed && next.RetainDataRetirementVersion == prior.RetainDataRetirementVersion &&
			next.RetainDataInventorySHA256 == prior.RetainDataInventorySHA256 && next.RetainedDataSHA256 == prior.RetainedDataSHA256
		valid = valid && reflect.DeepEqual(next.RetirementRetention, prior.RetirementRetention) && reflect.DeepEqual(next.RetiredData, prior.RetiredData)
	}
	if !valid {
		return sgError(domain.CodeConflict, "invalid project VM retirement transition")
	}
	if op.OpType == domain.OpRetire && next.RetirementRetention != nil {
		// Fence older writers in the same transaction that captures the timers.
		version := projectRetirementSchemaVersion
		if len(next.RetiredData) != 0 {
			var request struct {
				Contract string `json:"retirement_contract"`
			}
			if json.Unmarshal([]byte(op.Payload), &request) != nil || request.Contract != domain.RetiredDataGCContract || prior.State != domain.VmStopped {
				return sgError(domain.CodeConflict, "retired DATA requires the versioned retirement intent")
			}
			version = projectRetiredDataGCSchemaVersion
		}
		if err := s.advanceProjectSchemaLocked(version, false); err != nil {
			return err
		}
	}
	// The durable owner and disk identities may not be rewritten during a
	// retirement transition. Only the confirmed GC drops the OS inventory.
	expectedVolumes := prior.Volumes
	if op.OpType == domain.OpGC {
		if err := policy.AssertRetirementVolumeKinds(prior.Volumes); err != nil {
			return err
		}
		expectedVolumes = policy.GCRetainVolumes(prior.Volumes)
	}
	if !reflect.DeepEqual(expectedVolumes, next.Volumes) {
		return sgError(domain.CodeDataProtected, "project retirement must preserve retained volume inventory")
	}
	return policy.AssertRetirementData(prior)
}

func (s *Store) checkLegacyDataProtectionLocked(next domain.VmRecord, version int, op domain.Operation) error {
	var spec struct {
		VolumeID        string `json:"volume_id"`
		ExpectedVersion int    `json:"expected_version"`
	}
	if op.Status != domain.OpPending || op.VmID != next.VmID || op.ExpectedVmVersion == nil ||
		*op.ExpectedVmVersion != version || json.Unmarshal([]byte(op.Payload), &spec) != nil || spec.ExpectedVersion != version {
		return sgError(domain.CodeOwnership, "DATA protection must match the original operation")
	}
	prior, err := s.getVMLocked(next.VmID)
	if err != nil {
		return err
	}
	want, err := policy.ProtectLegacyData(prior, spec.VolumeID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(want, next) {
		return sgError(domain.CodeOCC, "DATA protection VM inventory differs")
	}
	var count, original int
	err = s.db.QueryRow(`SELECT count(*), count(CASE WHEN status='succeeded'
		AND json_extract(payload,'$.name')=?
		AND json_type(payload,'$.data_disk_gb')='integer'
		AND json_extract(payload,'$.data_disk_gb')>0
		AND json_type(payload,'$.data_protected')='false' THEN 1 END)
		FROM operations WHERE vm_id=? AND op_type='create'`, prior.Name, prior.VmID).Scan(&count, &original)
	if err != nil {
		return err
	}
	if count != 1 || original != 1 {
		return sgError(domain.CodeOwnership, "legacy DATA requires its original project create receipt")
	}
	return nil
}
