package executor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

type ResolveBlockedSpec struct {
	VmID               string
	OperationID        string
	ExpectedVersion    int
	RetryGuestShutdown bool
}

type noCutoverObservation struct {
	Audit       map[string]any
	OverlayPath string
	OverlayDev  uint64
	OverlayIno  uint64
	LiveState   string
	XMLUUID     string
}

func (a noCutoverObservation) same(b noCutoverObservation) bool {
	return a.OverlayPath == b.OverlayPath &&
		a.OverlayDev == b.OverlayDev && a.OverlayIno == b.OverlayIno &&
		a.LiveState == b.LiveState && a.XMLUUID == b.XMLUUID
}

// ResolveBlocked resumes the same fenced start/stop intent, or records verified
// no-cutover for replace_generation. Observations are gathered by the server;
// posted state/identity is never proof. Power recovery never clears an uncertain
// fence merely because the current state matches the journal.
func (e *Executor) ResolveBlocked(spec ResolveBlockedSpec) (domain.Operation, error) {
	if e.DenyHostMutate && len(e.AllowHostMutateUUID) == 0 {
		return domain.Operation{}, denyHostMutateErr()
	}
	if spec.VmID == "" || spec.OperationID == "" {
		return domain.Operation{}, &policy.Error{
			Code: domain.CodeUsage, Message: "resolve-blocked requires vm_id and blocked_operation_id",
		}
	}
	op, err := e.Store.GetOperation(spec.OperationID)
	if err != nil {
		return op, err
	}
	if op.OpType == domain.OpStart || op.OpType == domain.OpStop {
		return e.resumeBlockedPower(spec, op)
	}
	if err := e.denyIfHostMutate(); err != nil {
		return domain.Operation{}, err
	}
	if op.Status == domain.OpResolved && op.OpType == domain.OpReplaceGeneration && op.VmID == spec.VmID {
		return e.Store.ResolveBlockedNoCutover(store.ResolveBlockedSpec{
			VmID: spec.VmID, OperationID: spec.OperationID, ExpectedVersion: spec.ExpectedVersion,
			Observation: `{"idempotent":true}`,
		})
	}
	if op.Status != domain.OpBlocked || op.OpType != domain.OpReplaceGeneration || op.Stage != store.ResolveBlockedReplaceStage {
		return op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "resolve-blocked admits only blocked replace_generation at ambiguous_host_outcome",
			Details: map[string]any{
				"status": string(op.Status), "op_type": string(op.OpType), "stage": op.Stage,
			},
		}
	}
	if op.VmID != spec.VmID {
		return op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "blocked operation vm_id mismatch",
			Details: map[string]any{"op_vm_id": op.VmID, "vm_id": spec.VmID},
		}
	}
	vm, err := e.Store.GetVM(spec.VmID)
	if err != nil {
		return op, err
	}
	if vm.Version != spec.ExpectedVersion {
		return op, &policy.Error{
			Code:    domain.CodeOCC,
			Message: "vm version mismatch",
			Details: map[string]any{"expected": spec.ExpectedVersion, "actual": vm.Version},
		}
	}
	obs, err := e.observeNoCutover(vm, op)
	if err != nil {
		return op, err
	}
	again, err := e.observeNoCutover(vm, op)
	if err != nil {
		return op, err
	}
	if !obs.same(again) {
		return op, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "no-cutover observation drifted before commit",
			Details: map[string]any{
				"overlay": obs.OverlayPath, "dev": obs.OverlayDev, "ino": obs.OverlayIno,
			},
		}
	}
	raw, err := json.Marshal(obs.Audit)
	if err != nil {
		return op, err
	}
	return e.Store.ResolveBlockedNoCutover(store.ResolveBlockedSpec{
		VmID: spec.VmID, OperationID: spec.OperationID, ExpectedVersion: spec.ExpectedVersion,
		Observation: string(raw),
	})
}

func (e *Executor) observeNoCutover(vm domain.VmRecord, op domain.Operation) (noCutoverObservation, error) {
	empty := noCutoverObservation{}
	if e.Host == nil || e.Provisioner == nil || strings.TrimSpace(e.GCRoot) == "" {
		return empty, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "resolve-blocked requires live host XML and generation directory observation",
		}
	}
	fence, err := e.Store.FencingOpID(vm.VmID)
	if err != nil {
		return empty, err
	}
	if fence != op.OperationID {
		return empty, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "vm fence does not match blocked operation",
			Details: map[string]any{"fencing_op_id": fence, "operation_id": op.OperationID},
		}
	}
	if vm.LibvirtUUID == "" || vm.ActiveGenerationID == "" {
		return empty, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "journal uuid and active generation required for no-cutover observation",
		}
	}
	active := 0
	for _, g := range vm.Generations {
		if g.Active {
			active++
			if g.GenerationID != vm.ActiveGenerationID {
				return empty, &policy.Error{
					Code:    domain.CodeUnknownState,
					Message: "journal active generation does not match ActiveGenerationID",
				}
			}
		}
	}
	if len(vm.Generations) != 1 || active != 1 {
		return empty, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "journal has extra or missing generations; not observed no-cutover",
			Details: map[string]any{"count": len(vm.Generations), "active": active},
		}
	}
	wantOverlay := filepath.Clean(filepath.Join(e.GCRoot, vm.Name, "generations", vm.ActiveGenerationID, "os.qcow2"))
	contained, overlaySt, err := containNoSymlink(e.GCRoot, wantOverlay, false)
	if err != nil {
		return empty, err
	}
	wantOverlay = contained
	dev, ino, err := regularFileID(overlaySt)
	if err != nil {
		return empty, err
	}
	fsGens, err := listGenerationDirs(e.GCRoot, vm.Name, vm.ActiveGenerationID)
	if err != nil {
		return empty, err
	}
	snap, err := e.Host.Inspect(vm.Name, vm.LibvirtUUID)
	if err != nil {
		return empty, err
	}
	if snap.UUID != vm.LibvirtUUID || snap.Name != vm.Name {
		return empty, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "live domain identity mismatch",
			Details: map[string]any{"expect_uuid": vm.LibvirtUUID, "actual_uuid": snap.UUID, "actual_name": snap.Name},
		}
	}
	if err := liveStateConsistent(vm.State, snap.State); err != nil {
		return empty, err
	}
	rawXML, err := e.Provisioner.InspectDomainXML(vm.Name)
	if err != nil {
		return empty, err
	}
	xmlUUID, disks, err := provisioner.ParseDomainDisks(rawXML)
	if err != nil {
		return empty, err
	}
	if xmlUUID != vm.LibvirtUUID {
		return empty, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "live XML uuid mismatch",
			Details: map[string]any{"expect": vm.LibvirtUUID, "actual": xmlUUID},
		}
	}
	for i := range disks {
		if disks[i].File != "" {
			disks[i].File = filepath.Clean(disks[i].File)
		}
		if disks[i].BlockDev != "" {
			disks[i].BlockDev = filepath.Clean(disks[i].BlockDev)
		}
	}
	if err := matchLiveDisks(vm, wantOverlay, disks); err != nil {
		return empty, err
	}
	audit := map[string]any{
		"claim":                  "observed_no_cutover",
		"not_claimed":            "never_mutated",
		"libvirt_uuid":           snap.UUID,
		"libvirt_name":           snap.Name,
		"libvirt_state":          snap.State,
		"os_disk":                wantOverlay,
		"os_dev":                 dev,
		"os_ino":                 ino,
		"fs_generations":         fsGens,
		"journal_generation":     vm.ActiveGenerationID,
		"original_error_code":    op.ErrorCode,
		"original_error_message": op.ErrorMessage,
		"original_stage":         op.Stage,
		"blocked_operation_id":   op.OperationID,
		"note":                   "journal-consistent live state does not prove ACPI had no effect",
	}
	return noCutoverObservation{
		Audit: audit, OverlayPath: wantOverlay, OverlayDev: dev, OverlayIno: ino,
		LiveState: snap.State, XMLUUID: xmlUUID,
	}, nil
}

func liveStateConsistent(journal domain.VmState, live string) error {
	want := ""
	switch journal {
	case domain.VmActive:
		want = "running"
	case domain.VmStopped:
		want = "shutoff"
	default:
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "journal state is not eligible for no-cutover observation",
			Details: map[string]any{"journal_state": string(journal), "live_state": live},
		}
	}
	if live != want {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "live domain state is not consistent with journal",
			Details: map[string]any{"journal_state": string(journal), "live_state": live, "want": want},
		}
	}
	return nil
}

func matchLiveDisks(vm domain.VmRecord, wantOverlay string, disks []provisioner.LiveDisk) error {
	var osN int
	for _, d := range disks {
		if d.IsOSFile("vda", wantOverlay) {
			osN++
			continue
		}
		if d.Target == "vda" {
			return &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "live vda is not the journal OS overlay file disk",
				Details: map[string]any{
					"type": d.InferredType(), "device": d.DeviceKind(), "file": d.File, "want": wantOverlay,
				},
			}
		}
		if d.File == wantOverlay {
			return &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "journal OS overlay is attached on a non-vda target",
				Details: map[string]any{"target": d.Target},
			}
		}
		if err := diskExplainedByVolume(vm, d); err != nil {
			return err
		}
	}
	if osN != 1 {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "live XML must have exactly one vda file disk on the journal OS overlay",
			Details: map[string]any{"count": osN, "want": wantOverlay},
		}
	}
	return nil
}

func diskExplainedByVolume(vm domain.VmRecord, d provisioner.LiveDisk) error {
	src := ""
	switch d.InferredType() {
	case "file":
		src = d.File
	case "block":
		src = d.BlockDev
	default:
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "live disk is not an owned journal volume",
			Details: map[string]any{"target": d.Target, "type": d.InferredType(), "protocol": d.Protocol, "name": d.Name},
		}
	}
	if src == "" {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "live disk source is empty",
			Details: map[string]any{"target": d.Target, "type": d.InferredType()},
		}
	}
	for _, v := range vm.Volumes {
		if v.Path == "" {
			continue
		}
		if v.OwnerVmID != "" && v.OwnerVmID != vm.VmID {
			continue
		}
		if filepath.Clean(v.Path) == src {
			return nil
		}
	}
	return &policy.Error{
		Code:    domain.CodeUnknownState,
		Message: "live disk is not an owned journal volume",
		Details: map[string]any{"target": d.Target, "type": d.InferredType(), "source": src},
	}
}

func listGenerationDirs(gcRoot, name, expectGen string) ([]string, error) {
	dir := filepath.Join(gcRoot, name, "generations")
	abs, st, err := containNoSymlink(gcRoot, dir, true)
	if err != nil {
		return nil, err
	}
	_ = st
	ents, err := os.ReadDir(abs)
	if err != nil {
		return nil, err
	}
	var gens []string
	for _, ent := range ents {
		p := filepath.Join(abs, ent.Name())
		lst, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if lst.Mode()&os.ModeSymlink != 0 {
			return nil, &policy.Error{
				Code: domain.CodePolicyDeny, Message: "symlink denied in generations dir",
				Details: map[string]any{"path": p},
			}
		}
		if !lst.IsDir() || ent.Name() != expectGen {
			return nil, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "unexpected entry in generations directory",
				Details: map[string]any{"path": p, "want": expectGen},
			}
		}
		gens = append(gens, ent.Name())
	}
	sort.Strings(gens)
	if len(gens) != 1 || gens[0] != expectGen {
		return nil, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "filesystem generations are not exactly the journal active generation",
			Details: map[string]any{"fs": gens, "journal": expectGen},
		}
	}
	return gens, nil
}

func containNoSymlink(root, candidate string, lastMustDir bool) (string, os.FileInfo, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", nil, err
	}
	candAbs, err := filepath.Abs(candidate)
	if err != nil {
		return "", nil, err
	}
	rel, err := filepath.Rel(rootAbs, candAbs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", nil, &policy.Error{
			Code: domain.CodePolicyDeny, Message: "path escapes storage root",
			Details: map[string]any{"path": candidate, "root": rootAbs},
		}
	}
	st, err := os.Lstat(rootAbs)
	if err != nil {
		return "", nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return "", nil, &policy.Error{
			Code: domain.CodePolicyDeny, Message: "storage root must be a real directory",
			Details: map[string]any{"path": rootAbs},
		}
	}
	cur := rootAbs
	var last os.FileInfo = st
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				return "", nil, &policy.Error{
					Code: domain.CodePolicyDeny, Message: "path escapes storage root",
					Details: map[string]any{"path": candidate},
				}
			}
			cur = filepath.Join(cur, part)
			last, err = os.Lstat(cur)
			if err != nil {
				return "", nil, &policy.Error{
					Code:    domain.CodeUnknownState,
					Message: "observation path missing",
					Details: map[string]any{"path": cur, "err": err.Error()},
				}
			}
			if last.Mode()&os.ModeSymlink != 0 {
				return "", nil, &policy.Error{
					Code: domain.CodePolicyDeny, Message: "symlink denied in observation path",
					Details: map[string]any{"path": cur},
				}
			}
		}
	}
	if lastMustDir && !last.IsDir() {
		return "", nil, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "observation path is not a directory",
			Details: map[string]any{"path": candAbs},
		}
	}
	return candAbs, last, nil
}

func regularFileID(st os.FileInfo) (dev, ino uint64, err error) {
	if st == nil || !st.Mode().IsRegular() {
		return 0, 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "OS overlay is not a regular file",
		}
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		return 0, 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "OS overlay inode identity unavailable",
		}
	}
	return uint64(sys.Dev), uint64(sys.Ino), nil
}
