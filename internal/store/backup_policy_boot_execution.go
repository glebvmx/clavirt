package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// Server-derived phase input. The OFF/ON booleans are not observations: the
// native provider must independently observe and verify the exact binding.
func (s *Store) policyBootInputLocked(id string, b BackupPolicySlotIntent, on bool) (vm domain.VmRecord, binding BootPolicyBinding, stage string, after float64, err error) {
	var w policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &w); err != nil {
		return
	}
	if !w.valid() || w.Schema != 3 || w.OriginalVM.Version != b.ExpectedVersion || w.OriginalVM.VmID != b.VMID || w.OriginalVM.LibvirtUUID != b.VMUUID || w.OriginalVM.NodeID != b.SourceNode {
		err = policySlotErr("managed boot original worker required")
		return
	}
	vm = *w.OriginalVM
	stage = BackupPolicyWorkerClaimed
	after = float64(w.ClaimedAt.UnixNano()) / 1e9
	if on {
		var version int
		version, err = s.policyCaptureVersionLocked(id, b, w)
		if err != nil {
			return
		}
		var start BackupPolicyPowerLink
		if err = s.policyAuditLocked(id, BackupPolicyPowerRestored, &start); err != nil {
			return
		}
		var afterCapture float64
		if err = s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, BackupPolicyCaptureRecorded).Scan(&afterCapture); err != nil {
			return
		}
		var proof BackupPolicyPowerLink
		proof, err = s.policyPowerProofLocked(b, w, start.ChildID, domain.OpStart, version, afterCapture)
		if err != nil {
			return
		}
		if !backupSame(start, proof) {
			err = policySlotErr("boot ON requires original completed start")
			return
		}
		vm.Version = version + 1
		stage = BackupPolicyPowerRestored
		if err = s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, stage).Scan(&after); err != nil {
			return
		}
	}
	var inv struct {
		XML string `json:"xml_sha256"`
	}
	if err = json.Unmarshal(vm.ImportedInventory, &inv); err != nil {
		return
	}
	binding = BootPolicyBinding{VMID: b.VMID, UUID: b.VMUUID, Name: w.VMName, NodeID: b.SourceNode, HostUUID: b.SourceHost, ExpectedVersion: vm.Version, BeforeXMLSHA256: inv.XML, State: domain.VmActive, BeforeAutostart: !on, Autostart: on}
	raw, _ := json.Marshal(binding)
	sum := sha256.Sum256(raw)
	binding.ProfileSHA256 = hex.EncodeToString(sum[:])
	return
}

// BackupPolicyBootInput validates a fresh unfenced phase in one read snapshot.
// It neither creates a child nor authorizes native effects.
func (s *Store) BackupPolicyBootInput(id, owner string, on bool, now time.Time) (vm domain.VmRecord, binding BootPolicyBinding, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.db.Exec(`BEGIN`); err != nil {
		return
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	parent, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return
	}
	var stage string
	vm, binding, stage, _, err = s.policyBootInputLocked(id, b, on)
	if err != nil {
		return
	}
	if parent.Stage != stage {
		err = policySlotErr("boot execution phase differs")
		return
	}
	err = s.checkBackupVMLocked(BackupBinding{SourceVM: vm}, "")
	return
}

// CheckBackupPolicyBootClaim runs before and after every provider effect. It
// binds the full VM, original parent phase and actual fenced running child.
func (s *Store) CheckBackupPolicyBootClaim(id, owner, childID string, on bool, binding BootPolicyBinding, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	parent, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return err
	}
	vm, derived, stage, after, err := s.policyBootInputLocked(id, b, on)
	if err != nil {
		return err
	}
	if parent.Stage != stage || derived != binding {
		return policySlotErr("boot execution parent/profile differs")
	}
	return s.policyBootClaimLocked(b, vm, binding, childID, on, after, false)
}

func (s *Store) policyBootClaimLocked(b BackupPolicySlotIntent, vm domain.VmRecord, binding BootPolicyBinding, childID string, on bool, after float64, recovery bool) error {
	child, err := s.getOperationLocked(childID)
	if err != nil {
		return err
	}
	token, _ := BackupPolicyBootToken(b, on)
	raw, _ := json.Marshal(binding)
	statusOK := child.Status == domain.OpRunning
	if recovery {
		statusOK = statusOK || child.Status == domain.OpBlocked
	}
	if child.OpType != OpBootPolicy || child.VmID != b.VMID || child.ClientToken != token || child.Payload != string(raw) || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != vm.Version || child.CreatedAt < after || !statusOK || child.Stage != "boot_policy" {
		return policySlotErr("original fenced boot child required")
	}
	var claims int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=? AND event='boot_policy_claim'`, childID).Scan(&claims); err != nil {
		return err
	}
	if claims < 1 {
		return policySlotErr("original boot claim absent")
	}
	return s.checkBackupVMLocked(BackupBinding{SourceVM: vm}, childID)
}

// Recovery may outlive the capture lease. It is restricted to one ALREADY
// claimed child under a blocked parent; no new slot/child/continuation is admitted.
// A succeeded child is validated historically and grants no IO.
func (s *Store) CheckBackupPolicyBootRecovery(id, childID string, on bool, binding BootPolicyBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return err
	}
	defer func() { _, _ = s.db.Exec(`ROLLBACK`) }()
	parent, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	b, err := decodePolicySlot(parent)
	if err != nil {
		return err
	}
	if parent.Status != domain.OpBlocked || parent.Stage != BackupPolicySlotUnknown {
		return policySlotErr("boot recovery requires blocked original parent")
	}
	vm, derived, _, after, err := s.policyBootInputLocked(id, b, on)
	if err != nil {
		return err
	}
	if binding != derived {
		return policySlotErr("boot recovery profile differs")
	}
	child, err := s.getOperationLocked(childID)
	if err != nil {
		return err
	}
	if child.Status == domain.OpSucceeded {
		var w policyWorker
		if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &w); err != nil {
			return err
		}
		_, err = s.policyBootProofLocked(b, w, childID, on, vm.Version, after)
		return err
	}
	return s.policyBootClaimLocked(b, vm, binding, childID, on, after, true)
}
