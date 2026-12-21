package executor

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Cold migrate product invariants (plan SoT).
const (
	ColdMigrateSourceDisksRetainedUntilCleanup = true
	ColdMigrateNeverAutoWipeSource             = true
)

// ColdMigrateRefuseReason is a stable machine reason for preflight refusal.
type ColdMigrateRefuseReason string

const (
	ColdMigrateRefuseMissingIdempotency ColdMigrateRefuseReason = "missing_idempotency_key"
	ColdMigrateRefuseSourceNotShutOff   ColdMigrateRefuseReason = "source_not_shut_off"
	ColdMigrateRefuseExclusiveLock      ColdMigrateRefuseReason = "exclusive_lock_held"
	ColdMigrateRefuseDestCapacity       ColdMigrateRefuseReason = "dest_capacity_insufficient"
	ColdMigrateRefuseDestCollision      ColdMigrateRefuseReason = "dest_identity_collision"
	ColdMigrateRefuseProbeRequired      ColdMigrateRefuseReason = "cold_migrate_probe_unconfigured"
	ColdMigrateRefuseMigrateIncomplete  ColdMigrateRefuseReason = "migrate_not_complete"
	ColdMigrateRefuseTransportRequired  ColdMigrateRefuseReason = "cold_migrate_transport_unconfigured"
	ColdMigrateRefuseDefineNotCapable   ColdMigrateRefuseReason = "cold_migrate_define_not_capable"
)

// ColdMigrateHostSnapshot is injected test/host view — no libvirt in unit tests.
type ColdMigrateHostSnapshot struct {
	SourcePoweredOff          bool
	ExclusiveLockHeld         bool
	DestCapacityOK            bool
	DestIdentityCollision     bool
	MigrateCompleteForCleanup bool
	Plan                      *ColdMigratePlan
	SourceHostUUID            string
	DestHostUUID              string
}

// ColdMigrateProbe supplies host-local facts for preflight (optional on Executor).
type ColdMigrateProbe func(vm domain.VmRecord, destNode string) (ColdMigrateHostSnapshot, error)

// ColdMigrateProgress is durable-enough for resume (also mirrored in journal stage).
type ColdMigrateProgress struct {
	CopyDone   bool `json:"copy_done"`
	VerifyDone bool `json:"verify_done"`
	DefineDone bool `json:"define_done"`
}

// ColdMigrateTransport performs cold disk/XML steps. Tests inject a fake;
// configured nodes use the sealed native orchestration instead of this harness.
type ColdMigrateTransport interface {
	Copy(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error
	Verify(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error
	Define(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error
}

// ColdMigrateSpec starts cold migrate.
type ColdMigrateSpec struct {
	VmID            string
	DestNode        string
	IdempotencyKey  string
	ExpectedVersion int
	SourceNode      string
}

// ColdMigratePlanSpec is a read-only dry-run (no journal row, no transport).
type ColdMigratePlanSpec struct {
	VmID            string
	DestNode        string
	ExpectedVersion int
	SourceNode      string
	IdempotencyKey  string // optional; echoed for UI/resume preview only
}

// ColdMigrateXMLProvider supplies inactive domain XML for plan discovery (tests/lab).
type ColdMigrateXMLProvider func(vm domain.VmRecord) (string, error)

// ColdMigratePlanPreview is the verifiable dry-run document returned to API/UI.
type ColdMigratePlanPreview struct {
	Schema                string            `json:"schema"`
	DryRun                bool              `json:"dry_run"`
	HostEffect            bool              `json:"host_effect"`
	JournalEffect         bool              `json:"journal_effect"`
	VmID                  string            `json:"vm_id"`
	DestNode              string            `json:"dest_node"`
	SourceNode            string            `json:"source_node,omitempty"`
	IdempotencyKey        string            `json:"idempotency_key,omitempty"`
	ExpectedVersion       int               `json:"expected_version"`
	VMState               string            `json:"vm_state"`
	SourceDisksRetained   bool              `json:"source_disks_retained"`
	AutoWipeSource        bool              `json:"auto_wipe_source"`
	DestDefineOnly        bool              `json:"dest_define_only"`
	Promote               bool              `json:"promote"`
	Autofailover          bool              `json:"autofailover"`
	PreflightOK           bool              `json:"preflight_ok"`
	PreflightReasons      []string          `json:"preflight_reasons"`
	OneActiveOK           bool              `json:"one_active_ok"`
	SourcePoweredOff      bool              `json:"source_powered_off"`
	DestCapacityOK        bool              `json:"dest_capacity_ok"`
	DestIdentityCollision bool              `json:"dest_identity_collision"`
	PlanSource            string            `json:"plan_source"` // domain_xml | structural_only
	DomainName            string            `json:"domain_name,omitempty"`
	DomainUUID            string            `json:"domain_uuid,omitempty"`
	Files                 []ColdMigrateFile `json:"files,omitempty"`
	TransferBytes         int64             `json:"transfer_bytes,omitempty"`
	SourceFingerprint     string            `json:"source_fingerprint,omitempty"`
	NVRAMRel              string            `json:"nvram_rel,omitempty"`
	Notes                 []string          `json:"notes"`
}

// ColdMigrateCleanupSpec releases retained source disks (explicit step only).
type ColdMigrateCleanupSpec struct {
	VmID            string
	IdempotencyKey  string
	ExpectedVersion int
}

// ColdMigrateAllowedDestNodes — G8 offline inventory allowlist.
// Foreign dest_node refused fail-closed; no autofailover / promote / multi-node compose yet.
var ColdMigrateAllowedDestNodes = map[string]struct{}{
	"node-b": {},
}

// ValidateColdMigrateRequest fail-closed on missing idempotency key / foreign dest.
func ValidateColdMigrateRequest(idempotencyKey, destNode string) error {
	if strings.TrimSpace(idempotencyKey) == "" {
		return &policy.Error{
			Code:    domain.CodeUsage,
			Message: "missing field idempotency_key",
			Details: map[string]any{"reason": string(ColdMigrateRefuseMissingIdempotency)},
		}
	}
	destNode = strings.TrimSpace(destNode)
	if destNode == "" {
		return &policy.Error{Code: domain.CodeUsage, Message: "missing field dest_node"}
	}
	if _, ok := ColdMigrateAllowedDestNodes[destNode]; !ok {
		return &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "cold migrate dest_node not in allowlist",
			Details: map[string]any{"dest_node": destNode, "allowed": []string{"node-b"}},
		}
	}
	return nil
}

func ValidateColdMigrateCleanupRequest(idempotencyKey string) error {
	if strings.TrimSpace(idempotencyKey) == "" {
		return &policy.Error{
			Code:    domain.CodeUsage,
			Message: "missing field idempotency_key",
			Details: map[string]any{"reason": string(ColdMigrateRefuseMissingIdempotency)},
		}
	}
	return nil
}

func (e *Executor) validateColdMigrateRequest(token, dest string) error {
	if e.ColdMigrateNodes == nil {
		return ValidateColdMigrateRequest(token, dest)
	}
	if strings.TrimSpace(token) == "" || strings.TrimSpace(dest) == "" {
		return &policy.Error{Code: domain.CodeUsage, Message: "idempotency key and destination required"}
	}
	if dest != e.ColdMigrateNodes.Destination.ID {
		return migrationOwnershipError("destination is not the configured remote node")
	}
	return nil
}

// PreflightColdMigrate evaluates fail-closed checks without host I/O.
func PreflightColdMigrate(snap ColdMigrateHostSnapshot) *policy.Error {
	reasons := make([]string, 0, 4)
	if !snap.SourcePoweredOff {
		reasons = append(reasons, string(ColdMigrateRefuseSourceNotShutOff))
	}
	if snap.ExclusiveLockHeld {
		reasons = append(reasons, string(ColdMigrateRefuseExclusiveLock))
	}
	if !snap.DestCapacityOK {
		reasons = append(reasons, string(ColdMigrateRefuseDestCapacity))
	}
	if snap.DestIdentityCollision {
		reasons = append(reasons, string(ColdMigrateRefuseDestCollision))
	}
	if len(reasons) == 0 {
		return nil
	}
	return coldMigrateRefuseErr(reasons)
}

func PreflightColdMigrateCleanup(snap ColdMigrateHostSnapshot) *policy.Error {
	if !snap.MigrateCompleteForCleanup {
		return coldMigrateRefuseErr([]string{string(ColdMigrateRefuseMigrateIncomplete)})
	}
	return PreflightColdMigrate(snap)
}

func coldMigrateRefuseErr(reasons []string) *policy.Error {
	return &policy.Error{
		Code:    domain.CodePolicyDeny,
		Message: "cold migrate preflight refused",
		Details: map[string]any{
			"reasons":               reasons,
			"source_disks_retained": ColdMigrateSourceDisksRetainedUntilCleanup,
			"auto_wipe_source":      !ColdMigrateNeverAutoWipeSource,
		},
	}
}

func coldMigratePayload(spec ColdMigrateSpec, retained bool, prog ColdMigrateProgress) string {
	b, _ := json.Marshal(map[string]any{
		"dest_node":             spec.DestNode,
		"source_node":           spec.SourceNode,
		"source_disks_retained": retained,
		"auto_wipe_source":      false,
		"progress":              prog,
	})
	return string(b)
}

func parseColdMigrateProgress(payload string) ColdMigrateProgress {
	var wrap struct {
		Progress ColdMigrateProgress `json:"progress"`
	}
	_ = json.Unmarshal([]byte(payload), &wrap)
	return wrap.Progress
}

// progressFromColdMigrateJournal derives completed steps from durable stage
// (payload progress is best-effort; stage is the resume SoT after mid-fail).
func progressFromColdMigrateJournal(op domain.Operation) ColdMigrateProgress {
	prog := parseColdMigrateProgress(op.Payload)
	switch op.Stage {
	case "verify", "verify_failed":
		prog.CopyDone = true
	case "define", "define_failed":
		prog.CopyDone = true
		prog.VerifyDone = true
	case "complete":
		prog.CopyDone = true
		prog.VerifyDone = true
		prog.DefineDone = true
	}
	return prog
}

func coldMigrateResumeEligible(op domain.Operation) bool {
	if op.Status != domain.OpFailed {
		return false
	}
	switch op.Stage {
	case "copy", "copy_failed", "verify", "verify_failed", "define", "define_failed", "preflight_ok", "transport_failed":
		return true
	default:
		return strings.Contains(op.ErrorMessage, "cold migrate transport")
	}
}

func (e *Executor) failColdMigrateAt(id, stage string, err error) (domain.Operation, error) {
	code := string(domain.CodeInternal)
	msg := err.Error()
	if pe, ok := err.(*policy.Error); ok {
		code = string(pe.Code)
		msg = pe.Message
	}
	op, uerr := e.Store.UpdateOperation(id, domain.OpFailed, stage+"_failed", code, msg, "")
	if uerr != nil {
		return op, uerr
	}
	return op, err
}

// PlanColdMigrate returns a verifiable dry-run plan: allowlist + preflight + optional XML
// file list. No journal CreateOperation, no transport, no host mutate. Safe under DenyHostMutate.
func (e *Executor) PlanColdMigrate(spec ColdMigratePlanSpec) (ColdMigratePlanPreview, error) {
	preview := ColdMigratePlanPreview{
		Schema:              "clavirt-cold-migrate-plan-v1",
		DryRun:              true,
		HostEffect:          false,
		JournalEffect:       false,
		VmID:                spec.VmID,
		DestNode:            strings.TrimSpace(spec.DestNode),
		SourceNode:          strings.TrimSpace(spec.SourceNode),
		IdempotencyKey:      strings.TrimSpace(spec.IdempotencyKey),
		ExpectedVersion:     spec.ExpectedVersion,
		SourceDisksRetained: ColdMigrateSourceDisksRetainedUntilCleanup,
		AutoWipeSource:      false,
		DestDefineOnly:      true,
		Promote:             false,
		Autofailover:        false,
		PlanSource:          "structural_only",
		PreflightReasons:    []string{},
		Notes: []string{
			"dry_run: no operation journal row; execute uses POST /v1/vms/{id}/migrate-cold",
			"source disks retained until explicit cleanup-source ACCEPT (not offered as wipe)",
		},
	}
	// Reuse dest allowlist gate (foreign refuse); idempotency optional for plan-only.
	if err := e.validateColdMigrateRequest("plan-preview", preview.DestNode); err != nil {
		return preview, err
	}
	vm, err := e.Store.GetVM(spec.VmID)
	if err != nil {
		return preview, err
	}
	if vm.Version != spec.ExpectedVersion {
		return preview, &policy.Error{Code: domain.CodeOCC, Message: "expected_version mismatch"}
	}
	if e.ColdMigrateNodes != nil {
		if err := e.ColdMigrateNodes.ValidateRoute(vm, preview.SourceNode, preview.DestNode); err != nil {
			return preview, err
		}
		preview.SourceNode = vm.NodeID
	}
	preview.VMState = string(vm.State)
	preview.DomainName = vm.LibvirtName
	if preview.DomainName == "" {
		preview.DomainName = vm.Name
	}
	preview.DomainUUID = vm.LibvirtUUID

	incomplete, lerr := e.Store.ListIncompleteOperations()
	if lerr != nil {
		return preview, lerr
	}
	journalExclusive := ColdMigrateExclusiveLockHeld(incomplete, "")

	var observedPlan *ColdMigratePlan
	if e.ColdMigrateProbe == nil {
		// Honest incomplete preview: do not claim source-off / capacity as verified PASS.
		preview.PreflightOK = false
		preview.PreflightReasons = append(preview.PreflightReasons, string(ColdMigrateRefuseProbeRequired))
		preview.SourcePoweredOff = false
		preview.DestCapacityOK = false
		preview.OneActiveOK = !journalExclusive
		if journalExclusive {
			preview.PreflightReasons = append(preview.PreflightReasons, string(ColdMigrateRefuseExclusiveLock))
		}
		preview.Notes = append(preview.Notes,
			"cold_migrate_probe_unconfigured: incomplete preview — source_powered_off/dest_capacity not verified; preflight_ok=false")
	} else {
		snap, perr := e.ColdMigrateProbe(vm, preview.DestNode)
		if perr != nil {
			return preview, perr
		}
		observedPlan = snap.Plan
		if journalExclusive {
			snap.ExclusiveLockHeld = true
		}
		// OneActiveOK must match ExclusiveLockHeld after probe+journal merge (not journal-only).
		preview.OneActiveOK = !snap.ExclusiveLockHeld
		preview.SourcePoweredOff = snap.SourcePoweredOff
		preview.DestCapacityOK = snap.DestCapacityOK
		preview.DestIdentityCollision = snap.DestIdentityCollision
		if pf := PreflightColdMigrate(snap); pf != nil {
			preview.PreflightOK = false
			if reasons, ok := pf.Details["reasons"].([]string); ok {
				preview.PreflightReasons = reasons
			} else if raw, ok := pf.Details["reasons"].([]any); ok {
				for _, r := range raw {
					preview.PreflightReasons = append(preview.PreflightReasons, fmt.Sprint(r))
				}
			}
		} else {
			preview.PreflightOK = true
		}
	}

	if observedPlan != nil {
		preview.PlanSource = "validated_import_inventory"
		preview.Files = observedPlan.Files
		preview.NVRAMRel = observedPlan.NVRAMRel
		preview.TransferBytes = observedPlan.TransferBytes
		preview.SourceFingerprint = observedPlan.SourceFingerprint
		preview.DomainName, preview.DomainUUID = observedPlan.Name, observedPlan.UUID
	} else if e.ColdMigrateXMLProvider != nil {
		xml, xerr := e.ColdMigrateXMLProvider(vm)
		if xerr != nil {
			if coldMigrateXMLUnavailable(xerr) {
				preview.Notes = append(preview.Notes,
					"plan_source=structural_only: domain XML unavailable — file list omitted (not a migrate PASS)")
			} else {
				return preview, xerr
			}
		} else {
			plan, perr := DiscoverColdMigratePlan(xml)
			if perr != nil {
				return preview, perr
			}
			if berr := BindPlanToVM(plan, vm); berr != nil {
				return preview, berr
			}
			preview.PlanSource = "domain_xml"
			preview.Files = plan.Files
			preview.NVRAMRel = plan.NVRAMRel
			preview.DomainName = plan.Name
			preview.DomainUUID = plan.UUID
		}
	} else {
		preview.Notes = append(preview.Notes,
			"plan_source=structural_only: domain XML provider unset — file list omitted (not a migrate PASS)")
	}
	if e.ColdMigrateRuntimeDisabled {
		preview.PreflightOK = false
		preview.PreflightReasons = append(preview.PreflightReasons, string(ColdMigrateRefuseTransportRequired))
		preview.Notes = append(preview.Notes, "remote transfer and durable ownership cutover are not wired; execution disabled")
	}
	return preview, nil
}

// coldMigrateXMLUnavailable is true when read-only GetXMLDesc cannot supply XML
// (absent domain / unset lookup). Plan stays structural_only — not a hard API fail.
func coldMigrateXMLUnavailable(err error) bool {
	var pe *policy.Error
	return errors.As(err, &pe) && pe.Code == domain.CodeNotFound
}

// MigrateCold executes the sealed two-node protocol, or the offline harness
// when no node config exists. Runtime authorization and the daemon gate apply.
func (e *Executor) MigrateCold(spec ColdMigrateSpec) (domain.Operation, error) {
	return e.migrateCold(spec, true)
}

// PrepareColdMigration admits only a fenced intent for phase-level callers.
// It has the same authorization/gate as execution; HTTP execute uses MigrateCold.
func (e *Executor) PrepareColdMigration(spec ColdMigrateSpec) (domain.Operation, error) {
	return e.migrateCold(spec, false)
}

func (e *Executor) migrateCold(spec ColdMigrateSpec, execute bool) (domain.Operation, error) {
	if err := e.validateColdMigrateRequest(spec.IdempotencyKey, spec.DestNode); err != nil {
		return domain.Operation{}, err
	}
	if e.ColdMigrateRuntimeDisabled {
		return domain.Operation{}, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseTransportRequired)})
	}
	if err := e.denyIfColdMigrateVM(spec.VmID, ""); err != nil {
		return domain.Operation{}, err
	}
	if e.ColdMigrateNodes != nil {
		return e.prepareBoundColdMigration(spec, execute)
	}
	vm, err := e.Store.GetVM(spec.VmID)
	if err != nil {
		return domain.Operation{}, err
	}
	if vm.Version != spec.ExpectedVersion {
		return domain.Operation{}, &policy.Error{Code: domain.CodeOCC, Message: "expected_version mismatch"}
	}
	prog := ColdMigrateProgress{}
	payload := coldMigratePayload(spec, ColdMigrateSourceDisksRetainedUntilCleanup, prog)
	op, reused, err := e.Store.CreateOperation(
		domain.OpColdMigrate, spec.VmID, "preflight", spec.IdempotencyKey, payload, &spec.ExpectedVersion,
	)
	if err != nil {
		return op, err
	}
	if reused {
		if op.Status == domain.OpSucceeded {
			return op, nil
		}
		if coldMigrateResumeEligible(op) {
			prog = progressFromColdMigrateJournal(op)
			return e.runColdMigrateTransport(op, spec, vm, prog)
		}
		// Terminal failed preflight (or other) — idempotent replay returns journal row.
		return op, nil
	}

	if e.ColdMigrateProbe == nil {
		return e.failColdMigrateAt(op.OperationID, "preflight", coldMigrateRefuseErr([]string{string(ColdMigrateRefuseProbeRequired)}))
	}
	snap, err := e.ColdMigrateProbe(vm, spec.DestNode)
	if err != nil {
		return e.failColdMigrateAt(op.OperationID, "preflight", err)
	}
	// G4: one-active cold_migrate — other incomplete ops hold exclusive lock.
	if incomplete, lerr := e.Store.ListIncompleteOperations(); lerr != nil {
		return e.failColdMigrateAt(op.OperationID, "preflight", lerr)
	} else if ColdMigrateExclusiveLockHeld(incomplete, op.OperationID) {
		snap.ExclusiveLockHeld = true
	}
	if pf := PreflightColdMigrate(snap); pf != nil {
		return e.failColdMigrateAt(op.OperationID, "preflight", pf)
	}
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "preflight_ok", "", "", spec.VmID)
	if err != nil {
		return op, err
	}
	return e.runColdMigrateTransport(op, spec, vm, prog)
}

func (e *Executor) runColdMigrateTransport(op domain.Operation, spec ColdMigrateSpec, vm domain.VmRecord, prog ColdMigrateProgress) (domain.Operation, error) {
	if e.ColdMigrateTransport == nil {
		return e.failColdMigrateAt(op.OperationID, "transport", &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "cold migrate transport not configured",
			Details: map[string]any{
				"reason":                string(ColdMigrateRefuseTransportRequired),
				"source_disks_retained": true,
				"auto_wipe_source":      false,
			},
		})
	}

	var err error
	if !prog.CopyDone {
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "copy", "", "", spec.VmID)
		if err != nil {
			return op, err
		}
		if err = e.ColdMigrateTransport.Copy(vm, spec.DestNode, &prog); err != nil {
			return e.failColdMigrateAt(op.OperationID, "copy", err)
		}
		prog.CopyDone = true
	}
	if !prog.VerifyDone {
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "verify", "", "", spec.VmID)
		if err != nil {
			return op, err
		}
		if err = e.ColdMigrateTransport.Verify(vm, spec.DestNode, &prog); err != nil {
			return e.failColdMigrateAt(op.OperationID, "verify", err)
		}
		prog.VerifyDone = true
	}
	if !prog.DefineDone {
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "define", "", "", spec.VmID)
		if err != nil {
			return op, err
		}
		if err = e.ColdMigrateTransport.Define(vm, spec.DestNode, &prog); err != nil {
			return e.failColdMigrateAt(op.OperationID, "define", err)
		}
		prog.DefineDone = true
	}

	// Persist final progress into a succeeded op (payload not rewritten by UpdateOperation —
	// stage documents completion; retention invariant unchanged).
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpSucceeded, "complete", "", "", spec.VmID)
	if err != nil {
		return op, err
	}
	_ = coldMigratePayload(spec, true, prog) // documents final progress shape for callers/tests
	return op, nil
}

// CleanupColdMigrateSource is explicit retention release (scaffold — no erase).
func (e *Executor) CleanupColdMigrateSource(spec ColdMigrateCleanupSpec) (domain.Operation, error) {
	if e.ColdMigrateRuntimeDisabled {
		return domain.Operation{}, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseTransportRequired)})
	}
	if err := ValidateColdMigrateCleanupRequest(spec.IdempotencyKey); err != nil {
		return domain.Operation{}, err
	}
	if err := e.denyIfHostMutate(); err != nil {
		return domain.Operation{}, err
	}
	vm, err := e.Store.GetVM(spec.VmID)
	if err != nil {
		return domain.Operation{}, err
	}
	if vm.Version != spec.ExpectedVersion {
		return domain.Operation{}, &policy.Error{Code: domain.CodeOCC, Message: "expected_version mismatch"}
	}
	payload := fmt.Sprintf(`{"source_disks_retained":true,"auto_wipe_source":false}`)
	op, reused, err := e.Store.CreateOperation(
		domain.OpColdMigrateCleanup, spec.VmID, "preflight", spec.IdempotencyKey, payload, &spec.ExpectedVersion,
	)
	if err != nil {
		return op, err
	}
	if reused {
		return op, nil
	}
	if e.ColdMigrateProbe == nil {
		return e.failColdMigrateAt(op.OperationID, "preflight", coldMigrateRefuseErr([]string{string(ColdMigrateRefuseProbeRequired)}))
	}
	snap, err := e.ColdMigrateProbe(vm, "")
	if err != nil {
		return e.failColdMigrateAt(op.OperationID, "preflight", err)
	}
	if pf := PreflightColdMigrateCleanup(snap); pf != nil {
		return e.failColdMigrateAt(op.OperationID, "preflight", pf)
	}
	return e.failColdMigrateAt(op.OperationID, "cleanup", &policy.Error{
		Code:    domain.CodePolicyDeny,
		Message: "cold migrate cleanup-source not implemented (explicit retention release only; no auto wipe)",
		Details: map[string]any{"source_disks_retained": true, "auto_wipe_source": false},
	})
}

// MemoryColdMigrateTransport is an offline test double (no libvirt / no prod VM).
type MemoryColdMigrateTransport struct {
	FailOnceAt string // copy|verify|define
	failed     bool
	Copies     int
	Verifies   int
	Defines    int
}

func (t *MemoryColdMigrateTransport) Copy(_ domain.VmRecord, _ string, prog *ColdMigrateProgress) error {
	t.Copies++
	if t.FailOnceAt == "copy" && !t.failed {
		t.failed = true
		return &policy.Error{Code: domain.CodeInternal, Message: "injected copy failure", Details: map[string]any{"auto_wipe_source": false}}
	}
	prog.CopyDone = true
	return nil
}

func (t *MemoryColdMigrateTransport) Verify(_ domain.VmRecord, _ string, prog *ColdMigrateProgress) error {
	t.Verifies++
	if t.FailOnceAt == "verify" && !t.failed {
		t.failed = true
		return &policy.Error{Code: domain.CodeInternal, Message: "injected verify failure", Details: map[string]any{"auto_wipe_source": false}}
	}
	prog.VerifyDone = true
	return nil
}

func (t *MemoryColdMigrateTransport) Define(_ domain.VmRecord, _ string, prog *ColdMigrateProgress) error {
	t.Defines++
	if t.FailOnceAt == "define" && !t.failed {
		t.failed = true
		return &policy.Error{Code: domain.CodeInternal, Message: "injected define failure", Details: map[string]any{"auto_wipe_source": false}}
	}
	prog.DefineDone = true
	return nil
}
