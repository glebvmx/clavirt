package executor

import (
	"encoding/xml"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// ColdMigrateNodeBackend is an offline, in-process facade for one logical node.
// It does not open libvirt, SSH, or network. Used to compose source-local + dest-scoped
// behavior in contract tests without expanding ColdMigrateAllowedDestNodes.
type ColdMigrateNodeBackend struct {
	ID string

	// SourcePoweredOff is explicit fixture state — Probe must not invent true.
	SourcePoweredOff bool
	// SourceDisks: path → present. Harness must never mutate these maps.
	SourceDisks map[string]bool
	// DestObjects: VM-scoped staging keys → present (see CompositionDestObjectKey).
	DestObjects map[string]bool

	CapacityOK            bool
	DestIdentityCollision bool

	DefinedXMLs []string
	StartCalls  int
}

// CompositionDestObjectKey is the only dest object key a migrate of vm may create/require.
func CompositionDestObjectKey(vmID, vmName string) string {
	return "vm:" + strings.TrimSpace(vmID) + "/disk/" + strings.TrimSpace(vmName) + ".qcow2"
}

// DefineOnly records inactive define (no start). Offline stand-in for DefineXMLOnly.
func (n *ColdMigrateNodeBackend) DefineOnly(xmlBody string) error {
	if n == nil {
		return &policy.Error{Code: domain.CodeInternal, Message: "cold-migrate dest node nil"}
	}
	n.DefinedXMLs = append(n.DefinedXMLs, xmlBody)
	return nil
}

// Start is intentionally fail-closed for cold-migrate dest (define-only).
func (n *ColdMigrateNodeBackend) Start() error {
	if n == nil {
		return &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "cold migrate dest must stay defined-off (start forbidden in composition harness)",
			Details: map[string]any{"node": ""},
		}
	}
	n.StartCalls++
	return &policy.Error{
		Code:    domain.CodePolicyDeny,
		Message: "cold migrate dest must stay defined-off (start forbidden in composition harness)",
		Details: map[string]any{"node": n.ID},
	}
}

// ColdMigrateCompositionHarness pairs a source node with dest facades keyed by dest_node.
// Runtime allowlist is unchanged: dest keys outside ColdMigrateAllowedDestNodes still refuse
// at ValidateColdMigrateRequest before transport runs.
type ColdMigrateCompositionHarness struct {
	Source     *ColdMigrateNodeBackend
	DestByNode map[string]*ColdMigrateNodeBackend

	// sourceBaseline is a deep copy of Source.SourceDisks at CaptureSourceBaseline time.
	// SourceDisksUnchanged compares current map to this snapshot (false stays false).
	sourceBaseline map[string]bool

	FailOnceAt string
	failed     bool
	Copies     int
	Verifies   int
	Defines    int
}

// CaptureSourceBaseline freezes Source.SourceDisks for retain/unchanged checks.
// Call once after fixtures are set; does not mutate Source.
func (h *ColdMigrateCompositionHarness) CaptureSourceBaseline() {
	if h == nil {
		return
	}
	if h.Source == nil {
		h.sourceBaseline = nil // nil source → SourceDisksUnchanged stays false
		return
	}
	h.sourceBaseline = cloneBoolMap(h.Source.SourceDisks)
}

// Probe returns a ColdMigrateProbe that reads explicit source powered-off + dest capacity/collision.
func (h *ColdMigrateCompositionHarness) Probe() ColdMigrateProbe {
	return func(vm domain.VmRecord, destNode string) (ColdMigrateHostSnapshot, error) {
		if err := h.gateNodes(destNode); err != nil {
			return ColdMigrateHostSnapshot{}, err
		}
		dest := h.dest(destNode)
		return ColdMigrateHostSnapshot{
			SourcePoweredOff:      h.Source.SourcePoweredOff,
			DestCapacityOK:        dest.CapacityOK,
			DestIdentityCollision: dest.DestIdentityCollision,
			ExclusiveLockHeld:     false,
		}, nil
	}
}

// Transport returns a ColdMigrateTransport that mutates only the selected dest facade
// and never mutates source disk maps.
func (h *ColdMigrateCompositionHarness) Transport() ColdMigrateTransport {
	return h
}

func (h *ColdMigrateCompositionHarness) dest(destNode string) *ColdMigrateNodeBackend {
	if h == nil || h.DestByNode == nil {
		return nil
	}
	return h.DestByNode[strings.TrimSpace(destNode)]
}

// gateNodes fail-closed: source present, dest mapped, key/ID consistent, dest≠source.
func (h *ColdMigrateCompositionHarness) gateNodes(destNode string) error {
	if h == nil {
		return &policy.Error{Code: domain.CodeInternal, Message: "composition harness nil"}
	}
	if h.Source == nil {
		return &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "composition source node missing",
			Details: map[string]any{"reason": "source_missing"},
		}
	}
	destNode = strings.TrimSpace(destNode)
	dest := h.dest(destNode)
	if dest == nil {
		return &policy.Error{
			Code:    domain.CodeUsage,
			Message: "composition dest node not configured",
			Details: map[string]any{"dest_node": destNode},
		}
	}
	if dest.ID != destNode {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "composition dest map key/ID mismatch",
			Details: map[string]any{"key": destNode, "id": dest.ID},
		}
	}
	if dest == h.Source || (h.Source.ID != "" && dest.ID == h.Source.ID) {
		return &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "composition dest must differ from source",
			Details: map[string]any{"source_id": h.Source.ID, "dest_id": dest.ID},
		}
	}
	return nil
}

func (h *ColdMigrateCompositionHarness) Copy(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error {
	h.Copies++
	if h.FailOnceAt == "copy" && !h.failed {
		h.failed = true
		return &policy.Error{Code: domain.CodeInternal, Message: "injected copy failure", Details: map[string]any{"auto_wipe_source": false}}
	}
	if err := h.gateNodes(destNode); err != nil {
		return err
	}
	dest := h.dest(destNode)
	if dest.DestObjects == nil {
		dest.DestObjects = map[string]bool{}
	}
	// VM-scoped object only; do not touch SourceDisks; leave foreign dest keys unchanged.
	key := CompositionDestObjectKey(vm.VmID, vm.Name)
	dest.DestObjects[key] = true
	prog.CopyDone = true
	return nil
}

func (h *ColdMigrateCompositionHarness) Verify(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error {
	h.Verifies++
	if h.FailOnceAt == "verify" && !h.failed {
		h.failed = true
		return &policy.Error{Code: domain.CodeInternal, Message: "injected verify failure", Details: map[string]any{"auto_wipe_source": false}}
	}
	if err := h.gateNodes(destNode); err != nil {
		return err
	}
	dest := h.dest(destNode)
	key := CompositionDestObjectKey(vm.VmID, vm.Name)
	if dest.DestObjects == nil || !dest.DestObjects[key] {
		return &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "composition verify: current VM dest object missing",
			Details: map[string]any{"key": key, "vm_id": vm.VmID},
		}
	}
	prog.VerifyDone = true
	return nil
}

func (h *ColdMigrateCompositionHarness) Define(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error {
	h.Defines++
	if h.FailOnceAt == "define" && !h.failed {
		h.failed = true
		return &policy.Error{Code: domain.CodeInternal, Message: "injected define failure", Details: map[string]any{"auto_wipe_source": false}}
	}
	if err := h.gateNodes(destNode); err != nil {
		return err
	}
	dest := h.dest(destNode)
	key := CompositionDestObjectKey(vm.VmID, vm.Name)
	if dest.DestObjects == nil || !dest.DestObjects[key] {
		return &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "composition define: verified dest object missing",
			Details: map[string]any{"key": key},
		}
	}
	xmlBody, err := compositionDomainXML(vm)
	if err != nil {
		return err
	}
	plan := ColdMigratePlan{Name: strings.TrimSpace(vm.LibvirtName)}
	if plan.Name == "" {
		plan.Name = strings.TrimSpace(vm.Name)
	}
	if u := strings.TrimSpace(vm.LibvirtUUID); u != "" {
		plan.UUID = strings.ToLower(u)
	}
	if berr := BindPlanToVM(plan, vm); berr != nil {
		return berr
	}
	if err := dest.DefineOnly(xmlBody); err != nil {
		return err
	}
	prog.DefineDone = true
	return nil
}

// SourceDisksUnchanged is true iff Source is set, baseline captured, and SourceDisks
// equals the baseline bit-for-bit (including false entries). Nil source → false (no fabricated PASS).
func (h *ColdMigrateCompositionHarness) SourceDisksUnchanged() bool {
	if h == nil || h.Source == nil || h.sourceBaseline == nil {
		return false
	}
	return boolMapsEqual(h.Source.SourceDisks, h.sourceBaseline)
}

func compositionDomainXML(vm domain.VmRecord) (string, error) {
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if strings.TrimSpace(name) == "" {
		return "", &policy.Error{Code: domain.CodeUsage, Message: "composition define: missing domain name"}
	}
	var b strings.Builder
	b.WriteString("<domain><name>")
	if err := xml.EscapeText(&b, []byte(name)); err != nil {
		return "", err
	}
	b.WriteString("</name>")
	if u := strings.TrimSpace(vm.LibvirtUUID); u != "" {
		b.WriteString("<uuid>")
		if err := xml.EscapeText(&b, []byte(u)); err != nil {
			return "", err
		}
		b.WriteString("</uuid>")
	}
	b.WriteString("</domain>")
	return b.String(), nil
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	if in == nil {
		return map[string]bool{}
	}
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func boolMapsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		bv, ok := b[k]
		if !ok || bv != v {
			return false
		}
	}
	return true
}
