package store

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const BackupPolicyMetadataResolved = "backup_policy_metadata_resolved"

type BackupPolicyResolvedChild struct {
	ID      string          `json:"operation_id"`
	Type    domain.OpType   `json:"op_type"`
	Status  domain.OpStatus `json:"status"`
	Stage   string          `json:"stage"`
	Version int             `json:"expected_version"`
}
type BackupPolicyMetadataResolution struct {
	Schema          int                         `json:"schema"`
	SlotOperationID string                      `json:"slot_operation_id"`
	SlotKey         string                      `json:"slot_key"`
	Slot            BackupPolicySlotIntent      `json:"slot"`
	Owner           domain.VmRecord             `json:"owner"`
	Children        []BackupPolicyResolvedChild `json:"children"`
	ResolvedAt      time.Time                   `json:"resolved_at"`
	PolicyCompleted bool                        `json:"policy_completed"`
	VMFenceReleased bool                        `json:"vm_fence_released"`
	DataDeleted     bool                        `json:"data_deleted"`
}

func (s *Store) policyResolutionBasisLocked(id string, b BackupPolicySlotIntent) (domain.VmRecord, []BackupPolicyResolvedChild, error) {
	children := []BackupPolicyResolvedChild{}
	vm, fence, err := s.backupVMAndFenceLocked(b.VMID)
	if err != nil {
		return vm, children, err
	}
	if fence != "" {
		return vm, children, policySlotErr("metadata resolution cannot release a VM fence")
	}
	var busy int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE vm_id=? AND status NOT IN (?,?,?)`, b.VMID, string(domain.OpSucceeded), string(domain.OpFailed), string(domain.OpResolved)).Scan(&busy); err != nil {
		return vm, children, err
	}
	if busy != 0 {
		return vm, children, policySlotErr("metadata resolution requires terminal VM work")
	}
	var mode policyWorker
	if e := s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &mode); e == nil && mode.Schema == 3 {
		return s.managedResolutionBasisLocked(id)
	} else if e != nil && e != sql.ErrNoRows {
		return vm, children, e
	}
	key, _ := b.Key()
	prefix := "backup-policy:" + key + ":"
	rows, err := s.db.Query(`SELECT operation_id,op_type,vm_id,status,stage,error_code,error_message,created_at,updated_at,expected_vm_version,client_token,payload FROM operations WHERE client_token LIKE ? LIMIT 4`, prefix+"%")
	if err != nil {
		return vm, children, err
	}
	ops := map[string]domain.Operation{}
	for rows.Next() {
		op, e := scanOpRow(rows)
		if e != nil {
			rows.Close()
			return vm, children, e
		}
		phase := strings.TrimPrefix(op.ClientToken, prefix)
		if (phase != "stop" && phase != "capture" && phase != "start") || op.VmID != b.VMID || op.ExpectedVmVersion == nil {
			rows.Close()
			return vm, children, policySlotErr("unknown/foreign policy child namespace")
		}
		ops[phase] = op
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return vm, children, err
	}
	var w policyWorker
	err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &w)
	claimed := err == nil
	if err != nil && err != sql.ErrNoRows {
		return vm, children, err
	}
	if !claimed && len(ops) != 0 {
		return vm, children, policySlotErr("children have no owned worker journal")
	}
	expected, state := b.ExpectedVersion, vm.State
	if claimed {
		// Managed-boot worker recovery is deliberately not wired by this metadata
		// prerequisite. Never fold its extra OCC changes into legacy resolution.
		if w.Schema == 3 {
			return vm, children, policySlotErr("managed boot lineage requires explicit original-intent recovery")
		}
		if w.Schema != 2 || !slotHash.MatchString(w.Owner) || (w.InitialState != domain.VmActive && w.InitialState != domain.VmStopped) || vm.Name != w.VMName {
			return vm, children, policySlotErr("metadata resolution original power/name unknown")
		}
		state = w.InitialState
	}
	after := float64(w.ClaimedAt.UnixNano()) / 1e9
	appendChild := func(op domain.Operation) {
		children = append(children, BackupPolicyResolvedChild{op.OperationID, op.OpType, op.Status, op.Stage, *op.ExpectedVmVersion})
	}
	if stop, ok := ops["stop"]; ok {
		if stop.Status == domain.OpFailed {
			// This exact policy hook rejects before ClaimPowerVMOp (which
			// atomically records a binding/fence) and before any host callback.
			// Do not generalize this to failed/unknown power effects.
			var audits int
			if err = s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=?`, stop.OperationID).Scan(&audits); err != nil {
				return vm, children, err
			}
			if len(ops) != 1 || w.InitialState != domain.VmActive || stop.OpType != domain.OpStop || stop.Stage != "failed" || stop.ErrorCode != string(domain.CodeOwnership) || stop.ErrorMessage != "owned power node/source differs" || stop.CreatedAt < after || stop.UpdatedAt < stop.CreatedAt || *stop.ExpectedVmVersion != expected || audits != 0 {
				return vm, children, policySlotErr("failed stop is not a known preclaim rejection")
			}
		} else {
			if _, err = s.policyPowerProofLocked(b, w, stop.OperationID, domain.OpStop, expected, after); err != nil {
				return vm, children, err
			}
			expected++
			state = domain.VmStopped
			after = stop.UpdatedAt
		}
		appendChild(stop)
	}
	var captureVM *domain.VmRecord
	if capture, ok := ops["capture"]; ok {
		if state != domain.VmStopped || capture.OpType != domain.OpBackup || capture.CreatedAt < after || *capture.ExpectedVmVersion != expected {
			return vm, children, policySlotErr("capture resolution lineage differs")
		}
		binding, e := s.backupBindingLocked(capture.OperationID)
		if e != nil {
			return vm, children, e
		}
		source := binding.SourceVM
		if source.VmID != b.VMID || source.NodeID != b.SourceNode || source.LibvirtUUID != b.VMUUID || source.Version != expected || binding.HostUUID != b.SourceHost || source.Name != w.VMName {
			return vm, children, policySlotErr("capture resolution source binding differs")
		}
		switch {
		case capture.Status == domain.OpSucceeded && capture.Stage == BackupCompleted:
			if _, e = s.backupReceiptLocked(capture.OperationID); e != nil {
				return vm, children, e
			}
		case capture.Status == domain.OpResolved && capture.Stage == BackupAborted:
			var abort BackupAbortProof
			if e = s.policyAuditLocked(capture.OperationID, BackupAborted, &abort); e != nil {
				return vm, children, e
			}
			if e = abort.Validate(binding); e != nil {
				return vm, children, e
			}
		default:
			return vm, children, policySlotErr("capture requires completed archive or verified abort first")
		}
		captureVM = &source
		after = capture.UpdatedAt
		appendChild(capture)
	}
	if start, ok := ops["start"]; ok {
		if _, stopFound := ops["stop"]; !stopFound {
			return vm, children, policySlotErr("owned restart has no owned stop")
		}
		if _, err = s.policyPowerProofLocked(b, w, start.OperationID, domain.OpStart, expected, after); err != nil {
			return vm, children, err
		}
		expected++
		state = domain.VmActive
		appendChild(start)
	}
	var imported struct {
		Schema int    `json:"schema_version"`
		Node   string `json:"node_id"`
		UUID   string `json:"libvirt_uuid"`
	}
	if err = json.Unmarshal(vm.ImportedInventory, &imported); err != nil {
		return vm, children, err
	}
	if vm.Version != expected || vm.State != state || (vm.State != domain.VmStopped && vm.State != domain.VmActive) || vm.NodeID != b.SourceNode || vm.LibvirtUUID != b.VMUUID || !vm.DataProtected || (imported.Schema != 1 && imported.Schema != 2) || imported.Node != b.SourceNode || imported.UUID != b.VMUUID {
		return vm, children, policySlotErr("metadata resolution current owner/OCC/protection differs")
	}
	if captureVM != nil {
		pinned := *captureVM
		pinned.Version, pinned.State = expected, state
		if !backupSame(pinned, vm) {
			return vm, children, policySlotErr("metadata resolution resources/retention changed")
		}
	}
	for _, child := range children {
		if err = s.db.QueryRow(`SELECT COUNT(*) FROM vms WHERE fencing_op_id=?`, child.ID).Scan(&busy); err != nil {
			return vm, children, err
		}
		if busy != 0 {
			return vm, children, policySlotErr("metadata resolution child still owns a fence")
		}
	}
	return vm, children, nil
}

// Metadata only. Executor holds primary owner/session, separate grant and live
// exclusion. No VM/native/claim/point is changed; old-key replay is historical.
func (s *Store) ResolveBackupPolicyMetadata(id string, now time.Time) (BackupPolicyMetadataResolution, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out BackupPolicyMetadataResolution
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return out, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return out, err
	}
	b, err := decodePolicySlot(op)
	if err != nil {
		return out, err
	}
	key, _ := b.Key()
	if op.Status == domain.OpResolved && op.Stage == BackupPolicyMetadataResolved {
		err = s.policyAuditLocked(id, BackupPolicyMetadataResolved, &out)
		if err == nil && (out.Schema != 1 || out.SlotOperationID != id || out.SlotKey != key || out.Slot != b || out.PolicyCompleted || out.VMFenceReleased || out.DataDeleted) {
			err = policySlotErr("metadata resolution historical binding differs")
		}
		return out, err
	}
	if (op.Status != domain.OpBlocked && op.Status != domain.OpFailed) || op.Stage != BackupPolicySlotUnknown {
		return out, policySlotErr("only explicit failed/unknown metadata can resolve")
	}
	vm, children, err := s.policyResolutionBasisLocked(id, b)
	if err != nil {
		return out, err
	}
	out = BackupPolicyMetadataResolution{Schema: 1, SlotOperationID: id, SlotKey: key, Slot: b, Owner: vm, Children: children, ResolvedAt: now.UTC()}
	raw, err := json.Marshal(out)
	if err != nil {
		return out, err
	}
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicyMetadataResolved, string(raw), stamp); err != nil {
		return out, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=? WHERE operation_id=?`, string(domain.OpResolved), BackupPolicyMetadataResolved, stamp, id); err != nil {
		return out, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return out, err
	}
	committed = true
	return out, nil
}
