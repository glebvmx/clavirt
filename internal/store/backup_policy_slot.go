package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const OpBackupPolicySlot domain.OpType = "backup_policy_slot"
const BackupPolicySlotReserved = "backup_policy_slot_reserved"
const BackupPolicySlotUnknown = "backup_policy_slot_unknown"

// Server-assembled configuration/clock input, not a staff-supplied proof.
// This reserves metadata only; separate metadata leases/proofs grant no host execution.
type BackupPolicySlotIntent struct {
	Schema           int    `json:"schema"`
	PolicyID         string `json:"policy_id"`
	PolicyHash       string `json:"policy_hash"`
	AccountableOwner string `json:"accountable_owner"`
	VMID             string `json:"vm_id"`
	VMUUID           string `json:"vm_uuid"`
	SourceNode       string `json:"source_node"`
	SourceHost       string `json:"source_host"`
	TargetHost       string `json:"target_host"`
	SlotStart        string `json:"slot_start"`
	CadenceSeconds   int    `json:"cadence_s"`
	BudgetSeconds    int    `json:"budget_s"`
	RPOSeconds       int    `json:"rpo_s"`
	ExpectedVersion  int    `json:"expected_version"`
}

var slotName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$`)
var slotHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Key matches the pure planner's sorted JSON, including Python UTC isoformat.
func (r BackupPolicySlotIntent) Key() (string, error) {
	t, err := time.Parse(time.RFC3339Nano, r.SlotStart)
	if err != nil || t.Nanosecond()%1000 != 0 {
		return "", fmt.Errorf("canonical slot timestamp required")
	}
	format := "2006-01-02T15:04:05+00:00"
	if t.Nanosecond() != 0 {
		format = "2006-01-02T15:04:05.000000+00:00"
	}
	if t.UTC().Format(format) != r.SlotStart {
		return "", fmt.Errorf("UTC slot timestamp required")
	}
	if r.Schema != 1 || !slotName.MatchString(r.PolicyID) || !slotName.MatchString(r.AccountableOwner) || !slotName.MatchString(r.VMID) || !slotName.MatchString(r.SourceNode) || !slotHash.MatchString(r.PolicyHash) || r.ExpectedVersion < 1 || r.CadenceSeconds <= 0 || r.BudgetSeconds <= 0 || r.RPOSeconds <= 0 || r.RPOSeconds > 86400 || r.CadenceSeconds >= r.RPOSeconds || r.BudgetSeconds >= r.RPOSeconds || r.CadenceSeconds >= r.RPOSeconds-r.BudgetSeconds {
		return "", fmt.Errorf("explicit bounded policy/owner required")
	}
	for _, v := range []string{r.VMUUID, r.SourceHost, r.TargetHost} {
		if !backupUUID.MatchString(v) || v == "00000000-0000-0000-0000-000000000000" {
			return "", fmt.Errorf("canonical slot identity required")
		}
	}
	if r.SourceHost == r.TargetHost {
		return "", fmt.Errorf("independent target required")
	}
	raw, _ := json.Marshal(struct {
		PolicyID  string `json:"policy_id"`
		SlotStart string `json:"slot_start"`
		UUID      string `json:"vm_uuid"`
	}{r.PolicyID, r.SlotStart, r.VMUUID})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

func decodePolicySlot(op domain.Operation) (BackupPolicySlotIntent, error) {
	var b BackupPolicySlotIntent
	if op.OpType != OpBackupPolicySlot || op.VmID != "" {
		return b, &policy.Error{Code: domain.CodeOwnership, Message: "not a policy slot reservation"}
	}
	if err := json.Unmarshal([]byte(op.Payload), &b); err != nil {
		return b, err
	}
	key, err := b.Key()
	if err != nil || op.ClientToken != "backup-policy:"+key || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != b.ExpectedVersion {
		return b, &policy.Error{Code: domain.CodeUnknownState, Message: "slot intent/token/version binding differs"}
	}
	return b, nil
}

func (s *Store) BackupPolicySlot(id string) (domain.Operation, BackupPolicySlotIntent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, BackupPolicySlotIntent{}, err
	}
	b, err := decodePolicySlot(op)
	return op, b, err
}

// AdmitBackupPolicySlot records one immutable slot across independent handles.
// VMID is intentionally NULL on the outer operation: child backup admission
// rejects incomplete VM operations. The VM identity is bound inside the intent;
// the outer reservation never owns/releases a child VM fence or grants execution.
func (s *Store) AdmitBackupPolicySlot(r BackupPolicySlotIntent, observedHost string, now time.Time) (domain.Operation, BackupPolicySlotIntent, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var op domain.Operation
	key, err := r.Key()
	if err != nil {
		return op, r, false, &policy.Error{Code: domain.CodeUsage, Message: err.Error()}
	}
	if observedHost != r.SourceHost {
		return op, r, false, &policy.Error{Code: domain.CodeOwnership, Message: "slot is not on configured source host"}
	}
	if _, err = s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return op, r, false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	prior, err := s.getOperationByClientTokenLocked("backup-policy:" + key)
	if err == nil {
		original, e := decodePolicySlot(prior)
		if e != nil {
			return prior, original, true, e
		}
		compare := r
		compare.ExpectedVersion = original.ExpectedVersion
		if compare != original {
			return prior, original, true, &policy.Error{Code: domain.CodeConflict, Message: "slot key bound to different policy intent"}
		}
		return prior, original, true, nil // historical binding, never another worker
	}
	if pe, ok := err.(*policy.Error); !ok || pe.Code != domain.CodeNotFound {
		return op, r, false, err
	}
	start, _ := time.Parse(time.RFC3339Nano, r.SlotStart)
	if now.Before(start) || now.Sub(start) >= time.Duration(r.CadenceSeconds+r.BudgetSeconds)*time.Second {
		return op, r, false, &policy.Error{Code: domain.CodeUsage, Message: "new slot is future or expired"}
	}
	vm, fence, err := s.backupVMAndFenceLocked(r.VMID)
	if err != nil {
		return op, r, false, err
	}
	var inv struct {
		Schema int    `json:"schema_version"`
		Node   string `json:"node_id"`
		UUID   string `json:"libvirt_uuid"`
	}
	if err = json.Unmarshal(vm.ImportedInventory, &inv); err != nil {
		return op, r, false, &policy.Error{Code: domain.CodeOwnership, Message: "slot requires imported owner binding"}
	}
	if vm.Version != r.ExpectedVersion {
		return op, r, false, &policy.Error{Code: domain.CodeOCC, Message: "slot owner version differs"}
	}
	if vm.LibvirtUUID != r.VMUUID || vm.NodeID != r.SourceNode || !vm.DataProtected || (vm.State != domain.VmActive && vm.State != domain.VmStopped) || (inv.Schema != 1 && inv.Schema != 2) || inv.Node != vm.NodeID || inv.UUID != vm.LibvirtUUID {
		return op, r, false, &policy.Error{Code: domain.CodeOwnership, Message: "slot owner/protection/imported scope differs"}
	}
	var busy int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE vm_id=? AND status IN (?,?,?)`, r.VMID, string(domain.OpPending), string(domain.OpRunning), string(domain.OpBlocked)).Scan(&busy); err != nil {
		return op, r, false, err
	}
	if fence != "" || busy != 0 {
		return op, r, false, &policy.Error{Code: domain.CodeConflict, Message: "slot source has incomplete VM work"}
	}
	rows, err := s.db.Query(`SELECT operation_id,op_type,vm_id,status,stage,error_code,error_message,created_at,updated_at,expected_vm_version,client_token,payload FROM operations WHERE op_type=? AND status IN (?,?,?) LIMIT 1025`, string(OpBackupPolicySlot), string(domain.OpPending), string(domain.OpRunning), string(domain.OpBlocked))
	if err != nil {
		return op, r, false, err
	}
	count := 0
	for rows.Next() {
		prior, e := scanOpRow(rows)
		if e != nil {
			rows.Close()
			return op, r, false, e
		}
		b, e := decodePolicySlot(prior)
		if e != nil {
			rows.Close()
			return op, r, false, e
		}
		count++
		if b.VMID == r.VMID || b.VMUUID == r.VMUUID || count > 1024 {
			rows.Close()
			return op, r, false, &policy.Error{Code: domain.CodeConflict, Message: "unresolved policy slot retained"}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return op, r, false, err
	}
	raw, _ := json.Marshal(r)
	stamp := float64(now.UnixNano()) / 1e9
	op = domain.Operation{OperationID: "op-policy-" + key, OpType: OpBackupPolicySlot, Status: domain.OpPending, Stage: BackupPolicySlotReserved, CreatedAt: stamp, UpdatedAt: stamp, ExpectedVmVersion: &r.ExpectedVersion, ClientToken: "backup-policy:" + key, Payload: string(raw)}
	if _, err = s.db.Exec(`INSERT INTO operations(operation_id,op_type,vm_id,status,stage,created_at,updated_at,expected_vm_version,payload,client_token) VALUES(?,?,NULL,?,?,?,?,?,?,?)`, op.OperationID, string(op.OpType), string(op.Status), op.Stage, stamp, stamp, r.ExpectedVersion, op.Payload, op.ClientToken); err != nil {
		return op, r, false, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, op.OperationID, BackupPolicySlotReserved, op.Payload, stamp); err != nil {
		return op, r, false, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, r, false, err
	}
	committed = true
	return op, r, false, nil
}

// BlockBackupPolicySlot preserves all VM/child claims. No completion/abort or
// worker resume API exists in this increment; unknown outcomes stay unresolved.
func (s *Store) BlockBackupPolicySlot(id string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	if _, err = decodePolicySlot(op); err != nil {
		return op, err
	}
	if op.Status != domain.OpPending && op.Status != domain.OpRunning {
		return op, nil
	}
	op.Status, op.Stage, op.ErrorCode, op.ErrorMessage = domain.OpBlocked, BackupPolicySlotUnknown, string(domain.CodeUnknownState), "policy slot worker outcome unknown; no new capture authorized"
	op.UpdatedAt = float64(time.Now().UnixNano()) / 1e9
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,error_code=?,error_message=?,updated_at=? WHERE operation_id=?`, string(op.Status), op.Stage, op.ErrorCode, op.ErrorMessage, op.UpdatedAt, id); err != nil {
		return op, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, BackupPolicySlotUnknown, `{"vm_fence_released":false,"execution_granted":false}`, op.UpdatedAt); err != nil {
		return op, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return op, err
	}
	committed = true
	return op, nil
}
