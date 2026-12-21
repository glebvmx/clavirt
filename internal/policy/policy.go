// Package policy is pure admission / retention rules (G2). No host I/O.
package policy

import (
	"fmt"
	"math"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// Product GC volume-kind sets (fail-closed).
var (
	GCAllowedOSVolumeKinds = map[string]struct{}{
		"generation": {},
		"seed":       {},
		"nvram":      {},
	}
	GCAlwaysRetainVolumeKinds = map[string]struct{}{
		"data": {},
		"base": {},
	}
)

// IsRetirementData enumerates protected native DATA records, including cold-volume points.
func IsRetirementData(kind string) bool {
	return kind == "data" || kind == "data_snapshot" || kind == "data_retained"
}

// ProtectLegacyData returns the only metadata change allowed for an existing
// unprotected native project disk.
func ProtectLegacyData(vm domain.VmRecord, volumeID string) (domain.VmRecord, error) {
	if vm.State != domain.VmStopped || vm.RetainDataRetirement || vm.DataProtected || volumeID == "" {
		return vm, &Error{Code: domain.CodeConflict, Message: "stopped VM with unprotected DATA required"}
	}
	index := -1
	for i, v := range vm.Volumes {
		if IsRetirementData(v.Kind) {
			if index >= 0 || v.Kind != "data" || v.VolumeID != volumeID || v.OwnerVmID != vm.VmID || v.DataProtected {
				return vm, &Error{Code: domain.CodeOwnership, Message: "one matching unprotected DATA disk required"}
			}
			index = i
		}
	}
	if index < 0 {
		return vm, &Error{Code: domain.CodeOwnership, Message: "original DATA volume not found"}
	}
	vm.Volumes = append([]domain.Volume(nil), vm.Volumes...)
	vm.Volumes[index].DataProtected = true
	vm.DataProtected = true
	return vm, nil
}

// AssertRetirementSource admits a stopped VM or a legacy quarantine without DATA.
func AssertRetirementSource(vm domain.VmRecord) error {
	if !vm.RetainDataRetirement && vm.State == domain.VmStopped {
		return nil
	}
	if vm.RetainDataRetirement || vm.State != domain.VmQuarantined || vm.RetirementRetention != nil ||
		vm.QuarantineStartedAt == nil || !(*vm.QuarantineStartedAt > 0) || math.IsInf(*vm.QuarantineStartedAt, 0) {
		return &Error{Code: domain.CodeOwnership, Message: "retirement requires a stopped project VM"}
	}
	if vm.DataProtected {
		return &Error{Code: domain.CodeDataProtected, Message: "legacy quarantine with DATA requires separate review"}
	}
	for _, v := range vm.Volumes {
		if IsRetirementData(v.Kind) || v.DataProtected {
			return &Error{Code: domain.CodeDataProtected, Message: "legacy quarantine with DATA requires separate review"}
		}
	}
	return nil
}

// Retirement admits a protected primary DATA disk or an empty DATA inventory.
func AssertRetirementData(vm domain.VmRecord) error {
	hasPrimary := false
	for _, v := range vm.Volumes {
		if !IsRetirementData(v.Kind) {
			continue
		}
		if !vm.DataProtected || !v.DataProtected || v.OwnerVmID != vm.VmID {
			return &Error{Code: domain.CodeOwnership, Message: "retirement DATA protection or ownership is unverified"}
		}
		hasPrimary = hasPrimary || v.Kind == "data"
	}
	if vm.DataProtected && !hasPrimary {
		return &Error{Code: domain.CodeDataProtected, Message: "protected DATA volume is missing"}
	}
	return nil
}

// GCVolumeKindClass returns erase | retain | unknown.
func GCVolumeKindClass(kind string) string {
	if _, ok := GCAllowedOSVolumeKinds[kind]; ok {
		return "erase"
	}
	if _, ok := GCAlwaysRetainVolumeKinds[kind]; ok {
		return "retain"
	}
	return "unknown"
}

// AssertGCVolumeKinds denies GC when any kind is missing/unknown/not allowlisted.
func AssertGCVolumeKinds(volumes []domain.Volume) error {
	for _, v := range volumes {
		if GCVolumeKindClass(v.Kind) == "unknown" {
			return &Error{
				Code:    domain.CodeUnknownState,
				Message: "GC refused: volume kind missing or outside explicit OS allowlist / retain set",
				Details: map[string]any{
					"volume_id": v.VolumeID,
					"kind":      v.Kind,
				},
			}
		}
	}
	return nil
}

// AssertRetirementVolumeKinds additionally recognizes protected DATA snapshots
// and retained outputs. Only the explicit native retirement contract uses it.
func AssertRetirementVolumeKinds(volumes []domain.Volume) error {
	for _, v := range volumes {
		if IsRetirementData(v.Kind) {
			continue
		}
		if err := AssertGCVolumeKinds([]domain.Volume{v}); err != nil {
			return err
		}
	}
	return nil
}

// GCEraseVolumes returns volumes on the explicit OS allowlist only.
func GCEraseVolumes(volumes []domain.Volume) []domain.Volume {
	out := make([]domain.Volume, 0, len(volumes))
	for _, v := range volumes {
		if _, ok := GCAllowedOSVolumeKinds[v.Kind]; ok {
			out = append(out, v)
		}
	}
	return out
}

// GCRetainVolumes returns non-erasable volumes (retain set + unknown).
// Unknowns must already be denied by AssertCanGC before journal mutation.
func GCRetainVolumes(volumes []domain.Volume) []domain.Volume {
	out := make([]domain.Volume, 0, len(volumes))
	for _, v := range volumes {
		if _, ok := GCAllowedOSVolumeKinds[v.Kind]; !ok {
			out = append(out, v)
		}
	}
	return out
}

// Error mirrors Python PlatformError for differential compare (code + message).
type Error struct {
	Code    domain.Code
	Message string
	Details map[string]any
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

type Clock func() float64

type Policy struct {
	Clock            Clock
	RetentionSeconds float64
}

func New(clock Clock) *Policy {
	if clock == nil {
		clock = func() float64 { return 0 }
	}
	return &Policy{
		Clock:            clock,
		RetentionSeconds: domain.QuarantineRetentionSeconds,
	}
}

func (p *Policy) AssertCanStartStop(vm domain.VmRecord) error {
	if vm.State == domain.VmDestroyed {
		return &Error{Code: domain.CodeNotFound, Message: "vm destroyed"}
	}
	if vm.State == domain.VmQuarantined {
		return &Error{
			Code:    domain.CodePolicyDeny,
			Message: "quarantined vm cannot start/stop; restore first",
		}
	}
	return nil
}

func (p *Policy) AssertCanReplaceGeneration(vm domain.VmRecord) error {
	return p.AssertCanStartStop(vm)
}

func (p *Policy) AssertCanQuarantine(vm domain.VmRecord) error {
	if vm.DataProtected {
		return &Error{
			Code:    domain.CodeDataProtected,
			Message: "data-protected VM cannot enter quarantine via ordinary policy",
			Details: map[string]any{"vm_id": vm.VmID},
		}
	}
	for _, v := range vm.Volumes {
		if v.DataProtected {
			return &Error{
				Code:    domain.CodeDataProtected,
				Message: "VM has data-protected volume; quarantine denied",
				Details: map[string]any{"vm_id": vm.VmID},
			}
		}
	}
	if vm.State == domain.VmQuarantined {
		return &Error{Code: domain.CodeConflict, Message: "already quarantined"}
	}
	if vm.State == domain.VmDestroyed {
		return &Error{Code: domain.CodeNotFound, Message: "vm destroyed"}
	}
	return nil
}

func (p *Policy) AssertCanRemoveDataFlag(vm domain.VmRecord) error {
	return &Error{
		Code:    domain.CodeDataProtected,
		Message: "removing data protection via API/CLI/UI/GC is denied in v1",
		Details: map[string]any{"vm_id": vm.VmID},
	}
}

func (p *Policy) AssertCanDeleteVolume(vm domain.VmRecord, volumeID string) error {
	for _, v := range vm.Volumes {
		if v.VolumeID != volumeID {
			continue
		}
		if v.Kind == "base" {
			return &Error{
				Code:    domain.CodePolicyDeny,
				Message: "shared base volume delete denied",
				Details: map[string]any{"volume_id": volumeID, "path": v.Path},
			}
		}
		if v.DataProtected || vm.DataProtected {
			return &Error{
				Code:    domain.CodeDataProtected,
				Message: "data-protected volume delete denied",
				Details: map[string]any{
					"volume_id": volumeID,
					"detached":  v.OwnerVmID == "",
				},
			}
		}
		if v.OwnerVmID != "" && v.OwnerVmID != vm.VmID {
			return &Error{
				Code:    domain.CodeForeign,
				Message: "foreign volume ownership",
				Details: map[string]any{"volume_id": volumeID, "owner": v.OwnerVmID},
			}
		}
		return nil
	}
	return &Error{Code: domain.CodeNotFound, Message: fmt.Sprintf("volume %s", volumeID)}
}

func (p *Policy) AssertCanGC(vm domain.VmRecord) error {
	return p.AssertRetiredGC(vm, time.Time{})
}

func (p *Policy) AssertRetiredGC(vm domain.VmRecord, until time.Time) error {
	if vm.State != domain.VmQuarantined {
		return &Error{Code: domain.CodePolicyDeny, Message: "GC only for quarantined VMs"}
	}
	if vm.DataProtected && !vm.RetainDataRetirement {
		return &Error{Code: domain.CodeDataProtected, Message: "GC denied for data-protected resources"}
	}
	for _, v := range vm.Volumes {
		if v.DataProtected && !(vm.RetainDataRetirement && IsRetirementData(v.Kind) && v.OwnerVmID == vm.VmID) {
			return &Error{Code: domain.CodeDataProtected, Message: "GC denied for data-protected resources"}
		}
		if v.OwnerVmID != "" && v.OwnerVmID != vm.VmID {
			return &Error{
				Code:    domain.CodeForeign,
				Message: "foreign volume ownership; refuse GC",
				Details: map[string]any{"volume_id": v.VolumeID, "owner": v.OwnerVmID, "vm_id": vm.VmID},
			}
		}
		// Erasable kinds require explicit same-VM owner (no empty-owner erase).
		if GCVolumeKindClass(v.Kind) == "erase" && v.OwnerVmID != vm.VmID {
			return &Error{
				Code:    domain.CodeOwnership,
				Message: "erasable volume missing owner_vm_id match; refuse GC",
				Details: map[string]any{"volume_id": v.VolumeID, "kind": v.Kind, "owner": v.OwnerVmID},
			}
		}
	}
	for _, v := range vm.Volumes {
		if vm.RetainDataRetirement && IsRetirementData(v.Kind) {
			if v.OwnerVmID != vm.VmID || !v.DataProtected {
				return &Error{Code: domain.CodeDataProtected, Message: "retired DATA ownership/protection mismatch"}
			}
			continue
		}
		if err := AssertGCVolumeKinds([]domain.Volume{v}); err != nil {
			return err
		}
	}
	if vm.QuarantineStartedAt == nil {
		return &Error{
			Code:    domain.CodeUnknownState,
			Message: "quarantine_started_at missing; refuse GC",
		}
	}
	if math.IsNaN(*vm.QuarantineStartedAt) || math.IsInf(*vm.QuarantineStartedAt, 0) {
		return &Error{
			Code:    domain.CodeUnknownState,
			Message: "quarantine_started_at non-finite; refuse GC",
		}
	}
	now := p.Clock()
	if math.IsNaN(now) || math.IsInf(now, 0) {
		return &Error{
			Code:    domain.CodeUnknownState,
			Message: "clock is non-finite; refuse GC",
		}
	}
	elapsed := now - *vm.QuarantineStartedAt
	if math.IsNaN(elapsed) || math.IsInf(elapsed, 0) {
		return &Error{
			Code:    domain.CodeUnknownState,
			Message: "retention elapsed non-finite; refuse GC",
		}
	}
	retentionSeconds := p.RetentionSeconds
	if vm.RetainDataRetirement {
		retention := vm.EffectiveRetirementRetention()
		if !retention.Valid() {
			return &Error{Code: domain.CodeUnknownState, Message: "invalid retirement retention; refuse GC"}
		}
		retentionSeconds = float64(retention.OSSeconds)
	}
	if elapsed < retentionSeconds && !(vm.RetainDataRetirement && elapsed >= 0 && domain.RetirementWindowOpen(until)) {
		return &Error{
			Code:    domain.CodePolicyDeny,
			Message: "quarantine retention not elapsed",
			Details: map[string]any{
				"elapsed_s":          elapsed,
				"required_s":         retentionSeconds,
				"policy_retention_s": float64(domain.QuarantineRetentionSeconds),
			},
		}
	}
	return nil
}

func (p *Policy) AssertNameIPAvailable(
	name, ip string,
	existing []domain.ReservationView,
	exceptVmID string,
) error {
	active := domain.ReservationStates()
	for _, peer := range existing {
		if exceptVmID != "" && peer.VmID == exceptVmID {
			continue
		}
		if _, ok := active[peer.State]; !ok {
			continue
		}
		if name != "" && (peer.Name == name || peer.ReservedName == name) {
			return &Error{
				Code:    domain.CodeConflict,
				Message: "name or IP reserved/in use",
				Details: map[string]any{"conflict_vm_id": peer.VmID, "field": "name"},
			}
		}
		if ip != "" && (peer.IP == ip || peer.ReservedIP == ip) {
			return &Error{
				Code:    domain.CodeConflict,
				Message: "name or IP reserved/in use",
				Details: map[string]any{"conflict_vm_id": peer.VmID, "field": "ip"},
			}
		}
	}
	return nil
}

func (p *Policy) AssertSingleControlPlaneWriter(writers []string) error {
	active := make([]string, 0, len(writers))
	for _, w := range writers {
		if w != "" {
			active = append(active, w)
		}
	}
	if len(active) != 1 {
		return &Error{
			Code:    domain.CodePolicyDeny,
			Message: "exactly one control-plane writer required",
			Details: map[string]any{"writers": active},
		}
	}
	return nil
}

func (p *Policy) AssertOpAllowed(op domain.OpType, vm domain.VmRecord) error {
	switch op {
	case domain.OpStart, domain.OpStop:
		return p.AssertCanStartStop(vm)
	case domain.OpReplaceGeneration:
		return p.AssertCanReplaceGeneration(vm)
	case domain.OpQuarantine:
		return p.AssertCanQuarantine(vm)
	case domain.OpGC:
		return p.AssertCanGC(vm)
	case domain.OpRestore:
		if vm.State != domain.VmQuarantined {
			return &Error{Code: domain.CodePolicyDeny, Message: "restore requires quarantine"}
		}
		return nil
	case domain.OpCreate:
		return nil
	default:
		return &Error{Code: domain.CodeUsage, Message: fmt.Sprintf("unknown op %s", op)}
	}
}

// Case is the golden/differential input (no host I/O).
type Case struct {
	ID           string                   `json:"id"`
	Check        string                   `json:"check"`
	Clock        float64                  `json:"clock"`
	ClockInvalid string                   `json:"clock_invalid"`
	VolumeID     string                   `json:"volume_id"`
	Op           domain.OpType            `json:"op"`
	VM           domain.VmRecord          `json:"vm"`
	Name         string                   `json:"name"`
	IP           string                   `json:"ip"`
	ExceptVmID   string                   `json:"except_vm_id"`
	Existing     []domain.ReservationView `json:"existing"`
	Writers      []string                 `json:"writers"`
	ExpectCode   domain.Code              `json:"expect_code"`
}

func clockFor(c Case) Clock {
	switch c.ClockInvalid {
	case "nan":
		return func() float64 { return math.NaN() }
	case "inf":
		return func() float64 { return math.Inf(1) }
	default:
		v := c.Clock
		return func() float64 { return v }
	}
}

// EvalCase runs a named pure check for golden/differential harnesses.
func EvalCase(c Case) error {
	p := New(clockFor(c))
	switch c.Check {
	case "start_stop":
		return p.AssertCanStartStop(c.VM)
	case "replace_generation":
		return p.AssertCanReplaceGeneration(c.VM)
	case "quarantine":
		return p.AssertCanQuarantine(c.VM)
	case "remove_data_flag":
		return p.AssertCanRemoveDataFlag(c.VM)
	case "delete_volume":
		return p.AssertCanDeleteVolume(c.VM, c.VolumeID)
	case "gc":
		return p.AssertCanGC(c.VM)
	case "op_allowed":
		return p.AssertOpAllowed(c.Op, c.VM)
	case "name_reuse":
		return p.AssertNameIPAvailable(c.Name, c.IP, c.Existing, c.ExceptVmID)
	case "dual_writer":
		return p.AssertSingleControlPlaneWriter(c.Writers)
	default:
		return &Error{Code: domain.CodeUsage, Message: fmt.Sprintf("unknown check %s", c.Check)}
	}
}
