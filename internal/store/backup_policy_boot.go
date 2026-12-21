package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"github.com/glebvmx/clavirt/internal/domain"
	"time"
)

const BackupPolicyBootDisabled = "backup_policy_boot_disabled"
const BackupPolicyBootRestored = "backup_policy_boot_restored"

type BackupPolicyBootLink struct {
	Schema  int               `json:"schema"`
	ChildID string            `json:"child_id"`
	Binding BootPolicyBinding `json:"binding"`
}

func policyBootInventory(vm domain.VmRecord, xml string) error {
	var inv struct {
		Schema       int    `json:"schema_version"`
		Supported    bool   `json:"supported"`
		Ownership    string `json:"ownership"`
		ExistingVMID string `json:"existing_vm_id"`
		UUID         string `json:"libvirt_uuid"`
		Node         string `json:"node_id"`
		Name         string `json:"name"`
		XML          string `json:"xml_sha256"`
	}
	if json.Unmarshal(vm.ImportedInventory, &inv) != nil || inv.Schema != 1 || !inv.Supported || inv.Ownership != "journal_enrolled" || inv.ExistingVMID != vm.VmID || inv.UUID != vm.LibvirtUUID || inv.Node != vm.NodeID || inv.Name != vm.Name || vm.LibvirtName != vm.Name || !slotHash.MatchString(xml) || inv.XML != xml {
		return policySlotErr("managed boot original inventory differs")
	}
	return nil
}

func (w policyWorker) valid() bool {
	if w.Schema == 2 {
		return w.OriginalVM == nil
	}
	if w.Schema != 3 || w.OriginalVM == nil || w.InitialState != domain.VmActive {
		return false
	}
	vm := *w.OriginalVM
	var inv struct {
		XML string `json:"xml_sha256"`
	}
	if json.Unmarshal(vm.ImportedInventory, &inv) != nil {
		return false
	}
	return vm.Name == w.VMName && vm.State == w.InitialState && vm.DataProtected && policyBootInventory(vm, inv.XML) == nil
}

func BackupPolicyBootToken(b BackupPolicySlotIntent, on bool) (string, error) {
	key, err := b.Key()
	if err != nil {
		return "", err
	}
	phase := "boot-off"
	if on {
		phase = "boot-on"
	}
	return "backup-policy:" + key + ":" + phase, nil
}

// Read immutable real children, never caller-supplied native success/version.
func (s *Store) policyBootProofLocked(b BackupPolicySlotIntent, w policyWorker, childID string, on bool, version int, notBefore float64) (BackupPolicyBootLink, error) {
	var link BackupPolicyBootLink
	if !w.valid() || w.Schema != 3 || w.OriginalVM.Version != b.ExpectedVersion || w.OriginalVM.VmID != b.VMID || w.OriginalVM.NodeID != b.SourceNode || w.OriginalVM.LibvirtUUID != b.VMUUID {
		return link, policySlotErr("managed boot worker required")
	}
	child, err := s.getOperationLocked(childID)
	if err != nil {
		return link, err
	}
	token, _ := BackupPolicyBootToken(b, on)
	var binding BootPolicyBinding
	if json.Unmarshal([]byte(child.Payload), &binding) != nil {
		return link, policySlotErr("boot child payload invalid")
	}
	pinned := *w.OriginalVM
	pinned.Version = version
	if child.OpType != OpBootPolicy || child.VmID != b.VMID || child.ClientToken != token || child.ExpectedVmVersion == nil || *child.ExpectedVmVersion != version || child.CreatedAt < notBefore || child.UpdatedAt < child.CreatedAt || child.Status != domain.OpSucceeded || child.Stage != "done" || binding.VMID != b.VMID || binding.UUID != b.VMUUID || binding.NodeID != b.SourceNode || binding.HostUUID != b.SourceHost || binding.Name != w.VMName || binding.State != domain.VmActive || binding.ExpectedVersion != version || binding.Autostart != on || binding.BeforeAutostart == on || policyBootInventory(pinned, binding.BeforeXMLSHA256) != nil {
		return link, policySlotErr("owned completed boot child required")
	}
	digest := binding.ProfileSHA256
	binding.ProfileSHA256 = ""
	raw, _ := json.Marshal(binding)
	hash := sha256.Sum256(raw)
	binding.ProfileSHA256 = digest
	canonical, _ := json.Marshal(binding)
	if digest != hex.EncodeToString(hash[:]) || child.Payload != string(canonical) {
		return link, policySlotErr("boot profile digest or canonical intent differs")
	}
	var claims int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operation_audit WHERE operation_id=? AND event='boot_policy_claim'`, childID).Scan(&claims); err != nil {
		return link, err
	}
	if claims < 1 {
		return link, policySlotErr("boot child claim absent")
	}
	return BackupPolicyBootLink{1, childID, binding}, nil
}

func (s *Store) policyStopInputLocked(id string, b BackupPolicySlotIntent, w policyWorker) (int, string, error) {
	if !w.valid() {
		return 0, "", policySlotErr("worker lineage invalid")
	}
	if w.Schema == 2 {
		return b.ExpectedVersion, BackupPolicyWorkerClaimed, nil
	}
	var off BackupPolicyBootLink
	if err := s.policyAuditLocked(id, BackupPolicyBootDisabled, &off); err != nil {
		return 0, "", err
	}
	proof, err := s.policyBootProofLocked(b, w, off.ChildID, false, b.ExpectedVersion, float64(w.ClaimedAt.UnixNano())/1e9)
	if err != nil {
		return 0, "", err
	}
	if !backupSame(off, proof) {
		return 0, "", policySlotErr("boot OFF proof differs")
	}
	return b.ExpectedVersion + 1, BackupPolicyBootDisabled, nil
}

func (s *Store) policyBootRestoredLocked(id string, b BackupPolicySlotIntent, w policyWorker, version int) error {
	var afterStart float64
	if err := s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, BackupPolicyPowerRestored).Scan(&afterStart); err != nil {
		return err
	}
	var on BackupPolicyBootLink
	if err := s.policyAuditLocked(id, BackupPolicyBootRestored, &on); err != nil {
		return err
	}
	proof, err := s.policyBootProofLocked(b, w, on.ChildID, true, version, afterStart)
	if err != nil {
		return err
	}
	if !backupSame(on, proof) {
		return policySlotErr("boot ON proof differs")
	}
	return nil
}

// Parent metadata only. Never executes a setter, releases a fence or declares
// full protection. The old schema2 stop/start worker cannot accept boot links.
func (s *Store) RecordBackupPolicyBoot(id, owner, childID string, on bool, now time.Time) (BackupPolicyBootLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var link BackupPolicyBootLink
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return link, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	parent, b, err := s.policyLeaseLocked(id, owner, now)
	if err != nil {
		return link, err
	}
	var w policyWorker
	if err = s.policyAuditLocked(id, BackupPolicyWorkerClaimed, &w); err != nil {
		return link, err
	}
	if !w.valid() || w.Schema != 3 {
		return link, policySlotErr("managed boot opt-in required")
	}
	expected, event, stage := b.ExpectedVersion, BackupPolicyBootDisabled, BackupPolicyWorkerClaimed
	after := float64(w.ClaimedAt.UnixNano()) / 1e9
	if on {
		expected, err = s.policyCaptureVersionLocked(id, b, w)
		if err != nil {
			return link, err
		}
		var start BackupPolicyPowerLink
		if err = s.policyAuditLocked(id, BackupPolicyPowerRestored, &start); err != nil {
			return link, err
		}
		var afterCapture float64
		if err = s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, BackupPolicyCaptureRecorded).Scan(&afterCapture); err != nil {
			return link, err
		}
		proof, e := s.policyPowerProofLocked(b, w, start.ChildID, domain.OpStart, expected, afterCapture)
		if e != nil {
			return link, e
		}
		if !backupSame(start, proof) {
			return link, policySlotErr("boot restore start proof differs")
		}
		expected++
		event, stage = BackupPolicyBootRestored, BackupPolicyPowerRestored
		if err = s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, stage).Scan(&after); err != nil {
			return link, err
		}
	}
	if parent.Stage != stage && parent.Stage != event {
		return link, policySlotErr("boot phase already passed or prerequisite absent")
	}
	link, err = s.policyBootProofLocked(b, w, childID, on, expected, after)
	if err != nil {
		return link, err
	}
	vm, fence, err := s.backupVMAndFenceLocked(b.VMID)
	if err != nil {
		return link, err
	}
	pinned := *w.OriginalVM
	pinned.Version = expected + 1
	if fence != "" || !backupSame(vm, pinned) {
		return link, policySlotErr("boot current owner/resources/OCC/fence differs")
	}
	var prior BackupPolicyBootLink
	err = s.policyAuditLocked(id, event, &prior)
	if err == nil {
		if !backupSame(prior, link) {
			return link, policySlotErr("boot phase already linked")
		}
		return prior, nil
	}
	if err != sql.ErrNoRows {
		return link, err
	}
	raw, _ := json.Marshal(link)
	stamp := float64(now.UnixNano()) / 1e9
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, event, string(raw), stamp); err != nil {
		return link, err
	}
	if _, err = s.db.Exec(`UPDATE operations SET stage=?,updated_at=? WHERE operation_id=?`, event, stamp, id); err != nil {
		return link, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return link, err
	}
	committed = true
	return link, nil
}

func (s *Store) policyStopNotBeforeLocked(id string, w policyWorker) (float64, error) {
	after := float64(w.ClaimedAt.UnixNano()) / 1e9
	if w.Schema == 3 {
		err := s.db.QueryRow(`SELECT created_at FROM operation_audit WHERE operation_id=? AND event=?`, id, BackupPolicyBootDisabled).Scan(&after)
		return after, err
	}
	return after, nil
}
