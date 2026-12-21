package executor

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
)

func assertQemuChainFormatsQcow(path string, b []byte) error {
	isQcow := func(f string) bool { return f == "qcow2" || f == "qcow" }
	var imgs []struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(b, &imgs); err == nil {
		if len(imgs) == 0 {
			return &policy.Error{
				Code: domain.CodeUnknownState, Message: "qemu-img backing-chain empty format list",
				Details: map[string]any{"path": path},
			}
		}
		for i, im := range imgs {
			if !isQcow(im.Format) {
				return &policy.Error{
					Code:    domain.CodeUnknownState,
					Message: "qemu-img backing-chain refuse non-qcow format",
					Details: map[string]any{"path": path, "index": i, "format": im.Format},
				}
			}
		}
		return nil
	}
	var one struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(b, &one); err != nil || !isQcow(one.Format) {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img backing-chain refuse non-qcow format",
			Details: map[string]any{"path": path, "format": one.Format},
		}
	}
	return nil
}

// gcPlan is computed by assertGCPreflight before any host/file effect.
type gcPlan struct {
	EraseNVRAM bool
}

// assertGCPreflight runs before any host Undefine or file erase.
// Fail-closed: missing UUID (when Host set), path escape, symlink, DATA/base alias,
// foreign/unowned erase targets, own-domain disk refs, reverse refs from other domains
// (including backing chains), and exact XML NVRAM allowlist match.
func (e *Executor) assertGCPreflight(vm domain.VmRecord) (gcPlan, error) {
	plan := gcPlan{}
	// Native retirement checks both persistent and live peer XML, including
	// each file's declared format, backing chain and inode aliases.
	if vm.RetainDataRetirement {
		if err := e.verifyRetirementInventory(vm); err != nil {
			return plan, err
		}
	}
	if e.Host != nil {
		if vm.LibvirtUUID == "" {
			return plan, &policy.Error{
				Code:    domain.CodeOwnership,
				Message: "libvirt uuid required before GC host/file effects",
				Details: map[string]any{"vm_id": vm.VmID, "name": vm.Name},
			}
		}
	}
	root := e.gcRoot()
	if root == "" {
		for _, v := range policy.GCEraseVolumes(vm.Volumes) {
			if v.Path == "" {
				continue
			}
			if _, err := os.Lstat(v.Path); err == nil {
				return plan, &policy.Error{
					Code:    domain.CodePolicyDeny,
					Message: "GC storage root required before erasing existing paths",
					Details: map[string]any{"path": v.Path},
				}
			}
		}
		return plan, nil
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return plan, err
	}
	vmRoot, err := filepath.Abs(filepath.Join(rootAbs, vm.Name))
	if err != nil {
		return plan, err
	}

	retainCanon := map[string]string{}
	for _, v := range vm.Volumes {
		if (policy.GCVolumeKindClass(v.Kind) != "retain" && !(vm.RetainDataRetirement && policy.IsRetirementData(v.Kind))) || v.Path == "" {
			continue
		}
		abs, err := gcContainPath(rootAbs, vmRoot, v.Path, false)
		if err != nil {
			abs, err = gcContainPath(rootAbs, rootAbs, v.Path, false)
			if err != nil {
				return plan, &policy.Error{
					Code:    domain.CodePolicyDeny,
					Message: "GC refuse: retain volume path not containable",
					Details: map[string]any{"path": v.Path, "kind": v.Kind, "error": err.Error()},
				}
			}
		}
		retainCanon[abs] = v.Kind
	}

	eraseAbs := map[string]domain.Volume{}
	for _, v := range policy.GCEraseVolumes(vm.Volumes) {
		if v.Path == "" {
			return plan, &policy.Error{
				Code:    domain.CodeOwnership,
				Message: "erasable volume path empty; refuse GC",
				Details: map[string]any{"volume_id": v.VolumeID, "kind": v.Kind},
			}
		}
		abs, err := gcContainPath(rootAbs, vmRoot, v.Path, true)
		if err != nil {
			return plan, err
		}
		if k, ok := retainCanon[abs]; ok {
			return plan, &policy.Error{
				Code:    domain.CodePolicyDeny,
				Message: "GC refuse: erase path aliases DATA/base retain volume",
				Details: map[string]any{"path": abs, "retain_kind": k, "erase_kind": v.Kind},
			}
		}
		for rAbs, k := range retainCanon {
			if abs == rAbs || strings.HasPrefix(abs, rAbs+string(filepath.Separator)) {
				return plan, &policy.Error{
					Code:    domain.CodePolicyDeny,
					Message: "GC refuse: erase path collides with retain volume",
					Details: map[string]any{"path": abs, "retain": rAbs, "retain_kind": k},
				}
			}
		}
		eraseAbs[abs] = v
	}

	if err := e.assertGCDomainRefs(vm, rootAbs, vmRoot, eraseAbs, retainCanon); err != nil {
		return plan, err
	}
	if !vm.RetainDataRetirement {
		if err := e.assertGCReverseRefs(vm, eraseAbs); err != nil {
			return plan, err
		}
	}
	plan, err = e.planGCNVRAM(vm, rootAbs, vmRoot, eraseAbs)
	if err != nil {
		return plan, err
	}
	return plan, nil
}

func (e *Executor) gcRoot() string {
	if e.GCRoot != "" {
		return e.GCRoot
	}
	if p, ok := e.Provisioner.(*provisioner.LibvirtDisposable); ok && p != nil {
		if p.OverlayRoot != "" {
			return p.OverlayRoot
		}
		return p.SSDRoot
	}
	return ""
}

func (e *Executor) assertGCDomainRefs(
	vm domain.VmRecord,
	rootAbs, vmRoot string,
	eraseAbs map[string]domain.Volume,
	retainCanon map[string]string,
) error {
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || p == nil || p.Ops == nil {
		return nil
	}
	sources, present, err := p.Ops.DiskSources(vm.Name)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	volByAbs := map[string]domain.Volume{}
	for _, v := range vm.Volumes {
		if v.Path == "" {
			continue
		}
		abs, err := gcContainPath(rootAbs, vmRoot, v.Path, false)
		if err != nil {
			abs, err = gcContainPath(rootAbs, rootAbs, v.Path, false)
			if err != nil {
				continue
			}
		}
		volByAbs[abs] = v
	}
	for _, src := range sources {
		if src == "" {
			continue
		}
		abs, err := filepath.Abs(src)
		if err != nil {
			return &policy.Error{
				Code: domain.CodeOwnership, Message: "GC refuse: domain disk source not absolute",
				Details: map[string]any{"path": src},
			}
		}
		rel, err := filepath.Rel(rootAbs, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return &policy.Error{
				Code: domain.CodeForeign, Message: "GC refuse: domain disk source outside storage root",
				Details: map[string]any{"path": abs, "root": rootAbs},
			}
		}
		v, ok := volByAbs[abs]
		if !ok {
			relVM, err := filepath.Rel(vmRoot, abs)
			if err != nil || relVM == ".." || strings.HasPrefix(relVM, ".."+string(filepath.Separator)) {
				return &policy.Error{
					Code:    domain.CodeOwnership,
					Message: "GC refuse: domain disk source not in owned volume journal",
					Details: map[string]any{"path": abs},
				}
			}
			for rAbs, k := range retainCanon {
				if abs == rAbs || strings.HasPrefix(abs, rAbs+string(filepath.Separator)) {
					return &policy.Error{
						Code:    domain.CodePolicyDeny,
						Message: "GC refuse: domain sidecar collides with retain volume",
						Details: map[string]any{"path": abs, "retain": rAbs, "retain_kind": k},
					}
				}
			}
			continue
		}
		if policy.GCVolumeKindClass(v.Kind) == "erase" {
			if _, ok := eraseAbs[abs]; !ok {
				return &policy.Error{
					Code:    domain.CodeOwnership,
					Message: "GC refuse: domain erase source missing from erase set",
					Details: map[string]any{"path": abs, "kind": v.Kind},
				}
			}
		}
	}
	return nil
}

// assertGCReverseRefs refuses erase of any path still referenced by another domain
// (disk/cdrom file=, backingStore file=, or that file's qemu-img backing chain).
func (e *Executor) assertGCReverseRefs(vm domain.VmRecord, eraseAbs map[string]domain.Volume) error {
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || p == nil || p.Ops == nil {
		return nil
	}
	names, err := p.Ops.ListNames()
	if err != nil {
		return err
	}
	foreign := map[string]string{} // abs path → domain name
	for _, name := range names {
		if name == "" || name == vm.Name {
			continue
		}
		srcs, present, err := p.Ops.DiskSources(name)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		nv, domOK, err := p.Ops.NVRAMPath(name)
		if err != nil {
			return err
		}
		if domOK && nv != "" {
			srcs = append(srcs, nv)
		}
		for _, src := range srcs {
			if src == "" {
				continue
			}
			abs, err := filepath.Abs(src)
			if err != nil {
				return &policy.Error{
					Code:    domain.CodeUnknownState,
					Message: "GC refuse: foreign disk path not absolute; refuse erase",
					Details: map[string]any{"path": src, "other_domain": name, "error": err.Error()},
				}
			}
			chain, err := qemuBackingChain(abs)
			if err != nil {
				// Incomplete backing probe is UNKNOWN — never treat as "leaf only".
				return &policy.Error{
					Code:    domain.CodeUnknownState,
					Message: "GC refuse: backing chain probe incomplete; refuse erase",
					Details: map[string]any{"path": abs, "other_domain": name, "error": err.Error()},
				}
			}
			for _, c := range chain {
				if c == "" {
					continue
				}
				foreign[c] = name
			}
		}
	}
	for abs := range eraseAbs {
		if other, ok := foreign[abs]; ok {
			return &policy.Error{
				Code:    domain.CodeForeign,
				Message: "GC refuse: erase path referenced by another domain",
				Details: map[string]any{"path": abs, "other_domain": other},
			}
		}
	}
	return nil
}

func (e *Executor) planGCNVRAM(
	vm domain.VmRecord,
	rootAbs, vmRoot string,
	eraseAbs map[string]domain.Volume,
) (gcPlan, error) {
	plan := gcPlan{}
	p, ok := e.Provisioner.(*provisioner.LibvirtDisposable)
	if !ok || p == nil || p.Ops == nil {
		// No ops: never enable NVRAM erase (fail-closed).
		for _, v := range policy.GCEraseVolumes(vm.Volumes) {
			if v.Kind == "nvram" {
				return plan, &policy.Error{
					Code:    domain.CodePolicyDeny,
					Message: "GC refuse: nvram journal volume requires domain ops for XML allowlist",
					Details: map[string]any{"volume_id": v.VolumeID},
				}
			}
		}
		return plan, nil
	}
	nvXML, domOK, err := p.Ops.NVRAMPath(vm.Name)
	if err != nil {
		return plan, err
	}
	var journalNVRAM string
	for _, v := range policy.GCEraseVolumes(vm.Volumes) {
		if v.Kind != "nvram" {
			continue
		}
		abs, err := gcContainPath(rootAbs, vmRoot, v.Path, true)
		if err != nil {
			return plan, err
		}
		if journalNVRAM != "" && journalNVRAM != abs {
			return plan, &policy.Error{
				Code:    domain.CodeOwnership,
				Message: "GC refuse: multiple nvram erase paths",
				Details: map[string]any{"a": journalNVRAM, "b": abs},
			}
		}
		journalNVRAM = abs
		_ = eraseAbs
	}
	if !domOK {
		// Domain already gone: refuse NVRAM flag (nothing to erase via UndefineFlags).
		if journalNVRAM != "" {
			return plan, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "GC refuse: journal nvram present but domain missing; refuse NVRAM erase",
				Details: map[string]any{"path": journalNVRAM},
			}
		}
		return plan, nil
	}
	if nvXML == "" {
		if journalNVRAM != "" {
			return plan, &policy.Error{
				Code:    domain.CodeOwnership,
				Message: "GC refuse: journal nvram without XML <nvram> path",
				Details: map[string]any{"journal": journalNVRAM},
			}
		}
		return plan, nil
	}
	nvAbs, err := filepath.Abs(nvXML)
	if err != nil {
		return plan, &policy.Error{
			Code: domain.CodeOwnership, Message: "GC refuse: XML nvram path not absolute",
			Details: map[string]any{"path": nvXML},
		}
	}
	if journalNVRAM == "" {
		return plan, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "GC refuse: XML nvram present but not in owned erase journal allowlist",
			Details: map[string]any{"xml_nvram": nvAbs},
		}
	}
	if journalNVRAM != nvAbs {
		return plan, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "GC refuse: journal nvram path mismatch vs XML",
			Details: map[string]any{"journal": journalNVRAM, "xml": nvAbs},
		}
	}
	plan.EraseNVRAM = true
	return plan, nil
}

// qemuBackingChainProbe is the live probe; tests may replace via SetQEMUBackingChainProbeForTest.
var qemuBackingChainProbe = qemuBackingChainDefault

// SetQEMUBackingChainProbeForTest replaces the qemu-img backing probe. Restore with the returned func.
func SetQEMUBackingChainProbeForTest(fn func(string) ([]string, error)) func() {
	prev := qemuBackingChainProbe
	if fn == nil {
		qemuBackingChainProbe = qemuBackingChainDefault
	} else {
		qemuBackingChainProbe = fn
	}
	return func() { qemuBackingChainProbe = prev }
}

func qemuBackingChain(path string) ([]string, error) {
	return qemuBackingChainProbe(path)
}

func qemuImgInfoJSON(path string, backingChain bool) ([]byte, error) {
	args := []string{"info", "-U", "--output=json"}
	if backingChain {
		args = append(args, "--backing-chain")
	}
	args = append(args, path)
	cmd := exec.Command("qemu-img", args...)
	b, err := cmd.Output()
	if err != nil {
		msg := err.Error()
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			msg = strings.TrimSpace(string(ee.Stderr))
		}
		return nil, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img backing-chain probe failed",
			Details: map[string]any{"path": path, "error": msg},
		}
	}
	return b, nil
}

// absImageRef resolves ref absolute; relative refs are from the directory of baseImage.
func absImageRef(baseImage, ref string) (string, error) {
	if ref == "" {
		return "", &policy.Error{
			Code: domain.CodeUnknownState, Message: "empty image path in backing chain",
		}
	}
	if filepath.IsAbs(ref) {
		return filepath.Abs(ref)
	}
	return filepath.Abs(filepath.Join(filepath.Dir(baseImage), ref))
}

// parseQemuBackingChainJSON parses qemu-img --backing-chain JSON.
// Array: every element must have filename (no silent skip); relative paths resolve
// from the prior image directory. Single-object with backing-filename is incomplete
// (needTraverse=true). Leaf-only single object is complete.
func parseQemuBackingChainJSON(leafAbs string, b []byte) (chain []string, needTraverse bool, err error) {
	var imgs []struct {
		Filename string `json:"filename"`
	}
	if err := json.Unmarshal(b, &imgs); err != nil {
		var one struct {
			Filename    string `json:"filename"`
			BackingFile string `json:"backing-filename"`
		}
		if err2 := json.Unmarshal(b, &one); err2 != nil {
			return nil, false, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "qemu-img backing-chain JSON invalid",
				Details: map[string]any{"path": leafAbs, "error": err2.Error()},
			}
		}
		if one.Filename == "" {
			return nil, false, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "qemu-img backing-chain JSON missing filename",
				Details: map[string]any{"path": leafAbs},
			}
		}
		if one.BackingFile != "" {
			// Must not treat leaf+one as complete without full traversal.
			return nil, true, nil
		}
		a, err := absImageRef(leafAbs, one.Filename)
		if err != nil {
			return nil, false, err
		}
		return []string{a}, false, nil
	}
	if len(imgs) == 0 {
		return nil, false, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img backing-chain empty; refuse incomplete refs",
			Details: map[string]any{"path": leafAbs},
		}
	}
	out := make([]string, 0, len(imgs))
	prev := leafAbs
	for i, im := range imgs {
		if im.Filename == "" {
			return nil, false, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "qemu-img backing-chain array element missing filename; refuse incomplete refs",
				Details: map[string]any{"path": leafAbs, "index": i},
			}
		}
		a, err := absImageRef(prev, im.Filename)
		if err != nil {
			return nil, false, err
		}
		out = append(out, a)
		prev = a
	}
	return out, false, nil
}

// qemuBackingChainDefault returns the complete absolute backing chain for path.
// Fail-closed: qemu-img error, lock failure, invalid/incomplete JSON → error (not leaf-only).
func qemuBackingChainDefault(path string) ([]string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// -U/--force-share: read-only chain metadata while another process holds the
	// write lock (running guest). Does not drop guest locks.
	b, err := qemuImgInfoJSON(abs, true)
	if err != nil {
		return nil, err
	}
	// qemu-img may probe garbage as format=raw (exit 0), including one-element
	// --backing-chain arrays. Refuse any chain entry that is not qcow/qcow2.
	if err := assertQemuChainFormatsQcow(abs, b); err != nil {
		return nil, err
	}
	chain, needTraverse, err := parseQemuBackingChainJSON(abs, b)
	if err != nil {
		return nil, err
	}
	if needTraverse {
		return traverseBackingChain(abs)
	}
	return chain, nil
}

// traverseBackingChain walks backing-filename links via repeated qemu-img info -U
// until the base image. Relative backing paths resolve from the current image directory.
func traverseBackingChain(leafAbs string) ([]string, error) {
	const maxDepth = 32
	out := []string{}
	cur := leafAbs
	seen := map[string]struct{}{}
	for i := 0; i < maxDepth; i++ {
		if _, ok := seen[cur]; ok {
			return nil, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "qemu-img backing chain cycle; refuse incomplete refs",
				Details: map[string]any{"path": cur},
			}
		}
		seen[cur] = struct{}{}
		out = append(out, cur)
		b, err := qemuImgInfoJSON(cur, false)
		if err != nil {
			return nil, err
		}
		var one struct {
			Filename    string `json:"filename"`
			BackingFile string `json:"backing-filename"`
		}
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "qemu-img info JSON invalid during chain traversal",
				Details: map[string]any{"path": cur, "error": err.Error()},
			}
		}
		if one.BackingFile == "" {
			return out, nil
		}
		next, err := absImageRef(cur, one.BackingFile)
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return nil, &policy.Error{
		Code:    domain.CodeUnknownState,
		Message: "qemu-img backing chain exceeds max depth; refuse incomplete refs",
		Details: map[string]any{"path": leafAbs, "max_depth": maxDepth},
	}
}

func gcContainPath(rootAbs, requireUnder, candidate string, mustExistUnderVM bool) (string, error) {
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return "", &policy.Error{
			Code: domain.CodePolicyDeny, Message: "GC path not absolute",
			Details: map[string]any{"path": candidate},
		}
	}
	relRoot, err := filepath.Rel(rootAbs, abs)
	if err != nil || relRoot == ".." || strings.HasPrefix(relRoot, ".."+string(filepath.Separator)) {
		return "", &policy.Error{
			Code: domain.CodePolicyDeny, Message: "GC path escapes storage root",
			Details: map[string]any{"path": abs, "root": rootAbs},
		}
	}
	relVM, err := filepath.Rel(requireUnder, abs)
	if err != nil || relVM == ".." || strings.HasPrefix(relVM, ".."+string(filepath.Separator)) {
		if mustExistUnderVM {
			return "", &policy.Error{
				Code: domain.CodeOwnership, Message: "GC erase path outside owned vm root",
				Details: map[string]any{"path": abs, "vm_root": requireUnder},
			}
		}
	}
	cur := rootAbs
	if err := denyGCSymlink(cur); err != nil {
		return "", err
	}
	if relRoot != "." {
		for _, part := range strings.Split(relRoot, string(filepath.Separator)) {
			cur = filepath.Join(cur, part)
			st, err := os.Lstat(cur)
			if err != nil {
				if os.IsNotExist(err) {
					break
				}
				return "", err
			}
			if st.Mode()&os.ModeSymlink != 0 {
				return "", &policy.Error{
					Code: domain.CodePolicyDeny, Message: "symlink denied in GC path",
					Details: map[string]any{"path": cur},
				}
			}
		}
	}
	return abs, nil
}

func denyGCSymlink(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return &policy.Error{
			Code: domain.CodePolicyDeny, Message: "symlink denied in GC path",
			Details: map[string]any{"path": path},
		}
	}
	return nil
}
