package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
)

// Internal server-derived recovery basis. Never accepted as a staff proof.
// Actions settle original children or restore original availability, never capture.
type BackupPolicyRecoveryPlan struct {
	Slot     BackupPolicySlotIntent
	VM       domain.VmRecord
	Action   string
	Child    domain.Operation
	Children []BackupPolicyResolvedChild
}

func BackupPolicyRestoreBootToken(b BackupPolicySlotIntent) (string, error) {
	key, err := b.Key()
	if err != nil {
		return "", err
	}
	return "backup-policy:" + key + ":boot-restore", nil
}

func (s *Store) BackupPolicyManagedRecoveryPlan(id string) (out BackupPolicyRecoveryPlan, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN`); err != nil {
		return
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	return s.policyManagedRecoveryPlanLocked(id)
}

func (s *Store) policyManagedRecoveryPlanLocked(id string) (out BackupPolicyRecoveryPlan, err error) {
	parent, err := s.getOperationLocked(id)
	if err != nil {
		return
	}
	b, err := decodePolicySlot(parent)
	if err != nil {
		return
	}
	if parent.Status != domain.OpBlocked || parent.Stage != BackupPolicySlotUnknown {
		err = policySlotErr("managed recovery requires original blocked slot")
		return
	}
	var w policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &w); err != nil {
		return
	}
	if !w.valid() || w.Schema != 3 || w.OriginalVM.Version != b.ExpectedVersion || w.OriginalVM.VmID != b.VMID || w.OriginalVM.LibvirtUUID != b.VMUUID || w.OriginalVM.NodeID != b.SourceNode {
		err = policySlotErr("managed recovery original source unavailable")
		return
	}
	key, _ := b.Key()
	prefix := "backup-policy:" + key + ":"
	rows, err := s.db.Query(`SELECT operation_id,op_type,vm_id,status,stage,error_code,error_message,created_at,updated_at,expected_vm_version,client_token,payload FROM operations WHERE client_token LIKE ? LIMIT 7`, prefix+"%")
	if err != nil {
		return
	}
	ops := map[string]domain.Operation{}
	for rows.Next() {
		op, e := scanOpRow(rows)
		if e != nil {
			rows.Close()
			err = e
			return
		}
		phase := strings.TrimPrefix(op.ClientToken, prefix)
		if (phase != "boot-off" && phase != "stop" && phase != "capture" && phase != "start" && phase != "boot-on" && phase != "boot-restore") || op.VmID != b.VMID || op.ExpectedVmVersion == nil {
			rows.Close()
			err = policySlotErr("unowned managed recovery child")
			return
		}
		ops[phase] = op
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return
	}
	out.Slot = b
	out.VM = *w.OriginalVM
	out.Children = []BackupPolicyResolvedChild{}
	after := float64(w.ClaimedAt.UnixNano()) / 1e9
	seen := map[string]bool{}
	appendChild := func(phase string, op domain.Operation) {
		seen[phase] = true
		out.Children = append(out.Children, BackupPolicyResolvedChild{op.OperationID, op.OpType, op.Status, op.Stage, *op.ExpectedVmVersion})
	}
	pending := func(phase string, op domain.Operation, typ domain.OpType, token string) error {
		if (typ == domain.OpStart || typ == domain.OpStop) && op.Stage != "host_start" && op.Stage != "host_stop" && op.Stage != "host_confirm_running" && op.Stage != "host_confirm_shutoff" && op.Stage != "ambiguous_host_outcome" {
			return policySlotErr("managed recovery power stage differs")
		}
		if typ == domain.OpBackup && op.Stage != BackupSourceClaimed {
			return policySlotErr("managed recovery capture stage differs")
		}
		if op.OpType != typ || op.ClientToken != token || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != out.VM.Version || op.CreatedAt < after || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
			return policySlotErr("original claimed recovery intent required")
		}
		for k := range ops {
			if !seen[k] && k != phase {
				return policySlotErr("later work exists beyond unresolved child")
			}
		}
		out.Action = phase
		out.Child = op
		appendChild(phase, op)
		return s.checkBackupVMLocked(BackupBinding{SourceVM: out.VM}, op.OperationID)
	}
	off, found := ops["boot-off"]
	if !found {
		if len(ops) != 0 {
			err = policySlotErr("managed children have no original OFF")
			return
		}
		out.Action = "resolve"
		err = s.checkBackupVMLocked(BackupBinding{SourceVM: out.VM}, "")
		return
	}
	if off.Status != domain.OpSucceeded {
		token, _ := BackupPolicyBootToken(b, false)
		err = pending("boot-off", off, OpBootPolicy, token)
		if err == nil {
			binding := policyRecoveryBootBinding(b, w.OriginalVM, false, false)
			err = s.policyBootClaimLocked(b, out.VM, binding, off.OperationID, false, after, true)
		}
		return
	}
	if _, err = s.policyBootProofLocked(b, w, off.OperationID, false, out.VM.Version, after); err != nil {
		return
	}
	appendChild("boot-off", off)
	out.VM.Version++
	after = off.UpdatedAt
	stopCandidate, stopExists := ops["stop"]
	noEffectStop := false
	if stopExists && stopCandidate.Status == domain.OpFailed {
		var audits int
		if err = s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=?`, stopCandidate.OperationID).Scan(&audits); err != nil {
			return
		}
		noEffectStop = stopCandidate.OpType == domain.OpStop && stopCandidate.Stage == "failed" && stopCandidate.ErrorCode == string(domain.CodeOwnership) && stopCandidate.ErrorMessage == "owned power node/source differs" && *stopCandidate.ExpectedVmVersion == out.VM.Version && stopCandidate.CreatedAt >= after && stopCandidate.UpdatedAt >= stopCandidate.CreatedAt && audits == 0
	}
	if restore, ok := ops["boot-restore"]; ok {
		expectedCount := 2
		if noEffectStop {
			expectedCount++
			appendChild("stop", stopCandidate)
		}
		if len(ops) != expectedCount {
			err = policySlotErr("boot-only restore cannot overlap power/capture")
			return
		}
		binding := policyRecoveryBootBinding(b, w.OriginalVM, true, true)
		token, _ := BackupPolicyRestoreBootToken(b)
		if restore.Status != domain.OpSucceeded {
			err = pending("boot-restore", restore, OpBootPolicy, token)
			if err == nil {
				err = s.policyManagedBootRestoreClaimLocked(b, out.VM, binding, restore, after, true)
			}
			return
		}
		if err = s.policyManagedBootRestoreProofLocked(b, out.VM, binding, restore, after); err != nil {
			return
		}
		appendChild("boot-restore", restore)
		out.VM.Version++
		out.Action = "resolve"
		err = s.checkBackupVMLocked(BackupBinding{SourceVM: out.VM}, "")
		return
	}
	if noEffectStop {
		if len(ops) != 2 {
			err = policySlotErr("preclaim stop rejection has unexpected later work")
			return
		}
		appendChild("stop", stopCandidate)
		out.Action = "boot-restore"
		err = s.checkBackupVMLocked(BackupBinding{SourceVM: out.VM}, "")
		return
	}
	stop, found := ops["stop"]
	if !found {
		if len(ops) != 1 {
			err = policySlotErr("later work exists without owned stop")
			return
		}
		out.Action = "boot-restore"
		err = s.checkBackupVMLocked(BackupBinding{SourceVM: out.VM}, "")
		return
	}
	if stop.Status != domain.OpSucceeded {
		token, _ := BackupPolicyPowerToken(b, domain.OpStop)
		err = pending("stop", stop, domain.OpStop, token)
		if err == nil {
			err = s.policyRecoveryPowerBindingLocked(b, w, stop)
		}
		return
	}
	if _, err = s.policyPowerProofLocked(b, w, stop.OperationID, domain.OpStop, out.VM.Version, after); err != nil {
		return
	}
	appendChild("stop", stop)
	out.VM.Version++
	out.VM.State = domain.VmStopped
	after = stop.UpdatedAt
	if capture, ok := ops["capture"]; ok {
		token, _ := BackupPolicyCaptureToken(b)
		if capture.OpType != domain.OpBackup || capture.ClientToken != token || *capture.ExpectedVmVersion != out.VM.Version || capture.CreatedAt < after {
			err = policySlotErr("managed recovery capture intent differs")
			return
		}
		binding, e := s.backupBindingLocked(capture.OperationID)
		if e != nil {
			err = e
			return
		}
		if binding.HostUUID != b.SourceHost || !backupSame(binding.SourceVM, out.VM) {
			err = policySlotErr("managed recovery capture source differs")
			return
		}
		switch {
		case capture.Status == domain.OpSucceeded && capture.Stage == BackupCompleted:
			receipt, e := s.backupReceiptLocked(capture.OperationID)
			if e != nil {
				err = e
				return
			}
			if receipt.Target.NodeID != b.SourceNode || receipt.Target.HostUUID != b.SourceHost {
				err = policySlotErr("managed recovery requires original local archive")
				return
			}
		case capture.Status == domain.OpResolved && capture.Stage == BackupAborted:
			var proof BackupAbortProof
			if err = s.policyAuditLocked(capture.OperationID, BackupAborted, &proof); err != nil {
				return
			}
			if err = proof.Validate(binding); err != nil {
				return
			}
		default:
			err = pending("capture", capture, domain.OpBackup, token)
			return
		}
		appendChild("capture", capture)
		after = capture.UpdatedAt
	}
	start, found := ops["start"]
	if !found {
		for k := range ops {
			if !seen[k] {
				err = policySlotErr("later work exists before source restart")
				return
			}
		}
		out.Action = "start"
		err = s.checkBackupVMLocked(BackupBinding{SourceVM: out.VM}, "")
		return
	}
	if start.Status != domain.OpSucceeded {
		token, _ := BackupPolicyPowerToken(b, domain.OpStart)
		err = pending("start", start, domain.OpStart, token)
		if err == nil {
			err = s.policyRecoveryPowerBindingLocked(b, w, start)
		}
		return
	}
	if _, err = s.policyPowerProofLocked(b, w, start.OperationID, domain.OpStart, out.VM.Version, after); err != nil {
		return
	}
	appendChild("start", start)
	out.VM.Version++
	out.VM.State = domain.VmActive
	after = start.UpdatedAt
	on, found := ops["boot-on"]
	if !found {
		for k := range ops {
			if !seen[k] {
				err = policySlotErr("unowned work beyond source restart")
				return
			}
		}
		out.Action = "boot-on"
		err = s.checkBackupVMLocked(BackupBinding{SourceVM: out.VM}, "")
		return
	}
	if on.Status != domain.OpSucceeded {
		token, _ := BackupPolicyBootToken(b, true)
		err = pending("boot-on", on, OpBootPolicy, token)
		if err == nil {
			binding := policyRecoveryBootBinding(b, w.OriginalVM, true, false)
			err = s.policyBootClaimLocked(b, out.VM, binding, on.OperationID, true, after, true)
		}
		return
	}
	if _, err = s.policyBootProofLocked(b, w, on.OperationID, true, out.VM.Version, after); err != nil {
		return
	}
	appendChild("boot-on", on)
	out.VM.Version++
	out.Action = "resolve"
	if len(seen) != len(ops) {
		err = policySlotErr("unowned managed recovery work remains")
		return
	}
	err = s.checkBackupVMLocked(BackupBinding{SourceVM: out.VM}, "")
	return
}

func policyRecoveryBootBinding(b BackupPolicySlotIntent, original *domain.VmRecord, on, restore bool) BootPolicyBinding {
	var inv struct {
		XML string `json:"xml_sha256"`
	}
	_ = json.Unmarshal(original.ImportedInventory, &inv)
	version := b.ExpectedVersion
	if restore {
		version++
	} else if on {
		version += 3
	}
	binding := BootPolicyBinding{VMID: b.VMID, UUID: b.VMUUID, Name: original.Name, NodeID: b.SourceNode, HostUUID: b.SourceHost, ExpectedVersion: version, BeforeXMLSHA256: inv.XML, State: domain.VmActive, BeforeAutostart: !on, Autostart: on}
	raw, _ := json.Marshal(binding)
	sum := sha256.Sum256(raw)
	binding.ProfileSHA256 = hex.EncodeToString(sum[:])
	return binding
}

func (s *Store) policyRecoveryPowerBindingLocked(b BackupPolicySlotIntent, w policyWorker, op domain.Operation) error {
	var binding PowerNodeBinding
	if err := s.policyAuditLocked(op.OperationID, PowerNodeBindingEvent, &binding); err != nil {
		return err
	}
	if binding != (PowerNodeBinding{NodeID: b.SourceNode, HostUUID: b.SourceHost, LibvirtUUID: b.VMUUID, Name: w.VMName}) {
		return policySlotErr("managed power recovery physical source differs")
	}
	return nil
}

func (s *Store) policyManagedBootRestoreClaimLocked(b BackupPolicySlotIntent, vm domain.VmRecord, binding BootPolicyBinding, child domain.Operation, after float64, recover bool) error {
	token, _ := BackupPolicyRestoreBootToken(b)
	raw, _ := json.Marshal(binding)
	statusOK := child.Status == domain.OpRunning || recover && child.Status == domain.OpBlocked
	if child.OpType != OpBootPolicy || child.VmID != b.VMID || child.ClientToken != token || child.Payload != string(raw) || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != vm.Version || child.CreatedAt < after || !statusOK || child.Stage != "boot_policy" {
		return policySlotErr("original boot-only restoration claim required")
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=? AND event='boot_policy_claim'`, child.OperationID).Scan(&count); err != nil {
		return err
	}
	if count < 1 {
		return policySlotErr("boot-only restoration has no claim")
	}
	return s.checkBackupVMLocked(BackupBinding{SourceVM: vm}, child.OperationID)
}
func (s *Store) policyManagedBootRestoreProofLocked(b BackupPolicySlotIntent, vm domain.VmRecord, binding BootPolicyBinding, child domain.Operation, after float64) error {
	raw, _ := json.Marshal(binding)
	token, _ := BackupPolicyRestoreBootToken(b)
	if child.OpType != OpBootPolicy || child.VmID != b.VMID || child.ClientToken != token || child.Payload != string(raw) || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != vm.Version || child.CreatedAt < after || child.UpdatedAt < child.CreatedAt || child.Status != domain.OpSucceeded || child.Stage != "done" {
		return policySlotErr("boot-only restoration proof invalid")
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=? AND event='boot_policy_claim'`, child.OperationID).Scan(&count); err != nil {
		return err
	}
	if count < 1 {
		return policySlotErr("boot-only restoration claim missing")
	}
	return nil
}

// Check the current original child and source under a single read snapshot.
func (s *Store) CheckBackupPolicyManagedRecoveryClaim(id, childID, action string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	plan, err := s.policyManagedRecoveryPlanLocked(id)
	if err != nil {
		return err
	}
	if plan.Action != action || plan.Child.OperationID != childID || plan.Child.Status != domain.OpRunning {
		return policySlotErr("managed recovery child/phase changed")
	}
	return nil
}

func (s *Store) managedResolutionBasisLocked(id string) (domain.VmRecord, []BackupPolicyResolvedChild, error) {
	plan, err := s.policyManagedRecoveryPlanLocked(id)
	if err != nil {
		return plan.VM, nil, err
	}
	if plan.Action != "resolve" {
		return plan.VM, nil, policySlotErr("original source availability is not restored")
	}
	// All source work, including foreign tokens, must already be terminal.
	var busy int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE vm_id=? AND status NOT IN (?,?,?)`, plan.Slot.VMID, domain.OpSucceeded, domain.OpFailed, domain.OpResolved).Scan(&busy); err != nil {
		return plan.VM, nil, err
	}
	if busy != 0 {
		return plan.VM, nil, policySlotErr("managed resolution has unresolved VM work")
	}
	return plan.VM, plan.Children, nil
}
