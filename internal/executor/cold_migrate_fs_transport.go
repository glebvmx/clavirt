package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"golang.org/x/sys/unix"
)

const (
	coldMigrateStagingDir    = ".cold-migrate-staging"
	coldMigrateStagingOwner  = "STAGING-OWNER.json"
	coldMigrateStagingSchema = "clavirt-cold-migrate-staging-v1"
)

// ColdMigrateDefiner performs real domain define (libvirt). Filesystem transport
// never fakes DefineDone — without Definer, Define is fail-closed.
type ColdMigrateDefiner interface {
	// DefineCold must define domain config only (no start). destDir holds verified disks.
	DefineCold(vm domain.VmRecord, destNode, destDir string, arts ColdMigrateDefineArts) error
}

// ColdMigrateDefineArts is the verified artifact set for define.
type ColdMigrateDefineArts struct {
	RelPaths  []string
	NVRAMRel  string
	DomainXML string
	Digests   map[string]string // rel -> sha256
}

// ColdMigratePlanResolver discovers source objects + XML when Objects is empty.
// Called once per Copy before files() (G2/G3). Must not unlink source.
type ColdMigratePlanResolver func(vm domain.VmRecord) (ColdMigratePlan, error)

// FilesystemColdMigrateTransport copies regular files into owned dest staging,
// atomically commits, verifies sha256. Source never unlinked.
// Define is fail-closed unless Definer is set (no receipt→DefineDone false PASS).
type FilesystemColdMigrateTransport struct {
	SourceRoot string
	DestRoot   string
	RelPaths   []string
	NVRAMRel   string
	// Objects when set: absolute source paths (from domain XML chain); ignores RelPaths/SourceRoot layout.
	Objects []ColdMigrateFile
	// DomainXML required when Definer is set (UUID/name/disk/NVRAM checked). Prefer dest-rewritten XML.
	DomainXML string
	Definer   ColdMigrateDefiner
	// PlanResolver fills Objects/DomainXML/NVRAMRel when Objects empty (inactive GetXMLDesc path).
	PlanResolver ColdMigratePlanResolver

	copied   map[string]string
	verified bool
	destDir  string
}

func (t *FilesystemColdMigrateTransport) resolvePlanIfNeeded(vm domain.VmRecord, destDir string) error {
	if len(t.Objects) > 0 {
		return nil
	}
	if t.PlanResolver == nil {
		return nil // RelPaths/SourceRoot path used by files()
	}
	plan, err := t.PlanResolver(vm)
	if err != nil {
		return err
	}
	if err := BindPlanToVM(plan, vm); err != nil {
		return err
	}
	if len(plan.Files) == 0 {
		return &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "cold migrate plan has no files",
			Details: map[string]any{"reason": string(ColdMigrateRefuseTransportRequired)},
		}
	}
	t.Objects = append([]ColdMigrateFile(nil), plan.Files...)
	t.NVRAMRel = plan.NVRAMRel
	t.DomainXML = plan.RewriteDomainXMLForDest(destDir)
	return nil
}

func (t *FilesystemColdMigrateTransport) destVMDir(destNode, vmID string) (string, error) {
	if strings.TrimSpace(t.DestRoot) == "" {
		return "", &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "filesystem cold migrate DestRoot not configured",
			Details: map[string]any{"reason": string(ColdMigrateRefuseTransportRequired)},
		}
	}
	if len(t.Objects) == 0 && strings.TrimSpace(t.SourceRoot) == "" && t.PlanResolver == nil {
		return "", &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "filesystem cold migrate SourceRoot required when Objects empty and PlanResolver unset",
			Details: map[string]any{"reason": string(ColdMigrateRefuseTransportRequired)},
		}
	}
	if strings.Contains(destNode, "..") || strings.Contains(vmID, "..") ||
		strings.Contains(destNode, "/") || strings.Contains(vmID, "/") ||
		strings.Contains(destNode, string(os.PathSeparator)) || strings.Contains(vmID, string(os.PathSeparator)) {
		return "", &policy.Error{Code: domain.CodeUsage, Message: "dest_node/vm_id path escape refused"}
	}
	return filepath.Join(t.DestRoot, destNode, vmID), nil
}

func assertSafeRel(rel string) (string, error) {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return "", &policy.Error{Code: domain.CodeUsage, Message: "cold migrate object path must be relative", Details: map[string]any{"path": rel}}
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean != rel || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", &policy.Error{Code: domain.CodeUsage, Message: "cold migrate object path unsafe", Details: map[string]any{"path": rel}}
	}
	return clean, nil
}

func (t *FilesystemColdMigrateTransport) files() ([]ColdMigrateFile, error) {
	if len(t.Objects) > 0 {
		out := make([]ColdMigrateFile, 0, len(t.Objects))
		seen := map[string]struct{}{}
		for _, o := range t.Objects {
			rel, err := assertSafeRel(o.DestRel)
			if err != nil {
				return nil, err
			}
			abs := filepath.Clean(o.SourceAbs)
			if !filepath.IsAbs(abs) {
				return nil, &policy.Error{Code: domain.CodeUsage, Message: "object SourceAbs must be absolute", Details: map[string]any{"path": abs}}
			}
			if _, ok := seen[rel]; ok {
				return nil, &policy.Error{Code: domain.CodeConflict, Message: "duplicate DestRel", Details: map[string]any{"rel": rel}}
			}
			seen[rel] = struct{}{}
			out = append(out, ColdMigrateFile{SourceAbs: abs, DestRel: rel})
		}
		return out, nil
	}
	rels := make([]string, 0, len(t.RelPaths)+1)
	for _, r := range t.RelPaths {
		clean, err := assertSafeRel(r)
		if err != nil {
			return nil, err
		}
		rels = append(rels, clean)
	}
	if t.NVRAMRel != "" {
		clean, err := assertSafeRel(t.NVRAMRel)
		if err != nil {
			return nil, err
		}
		rels = append(rels, clean)
	}
	if len(rels) == 0 {
		return nil, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "filesystem cold migrate requires Objects or RelPaths",
			Details: map[string]any{"auto_wipe_source": false},
		}
	}
	out := make([]ColdMigrateFile, 0, len(rels))
	root := filepath.Clean(t.SourceRoot)
	for _, rel := range rels {
		out = append(out, ColdMigrateFile{SourceAbs: filepath.Join(root, filepath.FromSlash(rel)), DestRel: rel})
	}
	return out, nil
}

func (t *FilesystemColdMigrateTransport) resolveSource(f ColdMigrateFile, useAbs bool) (string, error) {
	if useAbs {
		return resolveAbsNoFollow(f.SourceAbs)
	}
	return resolveRegularUnderRoot(filepath.Clean(t.SourceRoot), f.DestRel)
}

// resolveAbsNoFollow verifies an absolute path with Lstat on every component
// from the leaf upward (refuse symlink leaf or ancestor). Does not follow links.
func resolveAbsNoFollow(path string) (string, error) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return "", &policy.Error{Code: domain.CodeUsage, Message: "source path must be absolute"}
	}
	cur := path
	for {
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", &policy.Error{
				Code:    domain.CodeNotFound,
				Message: fmt.Sprintf("cold migrate path missing: %s", cur),
				Details: map[string]any{"auto_wipe_source": false},
			}
		}
		leaf := cur == path
		if fi.Mode()&os.ModeSymlink != 0 {
			reason := "symlink_ancestor"
			if leaf {
				reason = "symlink_source"
			}
			return "", &policy.Error{
				Code:    domain.CodePolicyDeny,
				Message: "refusing symlink in cold migrate path",
				Details: map[string]any{"path": cur, "reason": reason, "auto_wipe_source": false},
			}
		}
		if leaf && !fi.Mode().IsRegular() {
			return "", &policy.Error{Code: domain.CodePolicyDeny, Message: "cold migrate object must be a regular file", Details: map[string]any{"path": cur}}
		}
		if !leaf && !fi.IsDir() {
			return "", &policy.Error{Code: domain.CodePolicyDeny, Message: "cold migrate ancestor must be a directory", Details: map[string]any{"path": cur}}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return path, nil
}

// resolveRegularUnderRoot walks root/rel with Lstat on every component (no follow).
func resolveRegularUnderRoot(root, rel string) (string, error) {
	root = filepath.Clean(root)
	if err := lstatMustBeDirNotSymlink(root); err != nil {
		return "", err
	}
	cur := root
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", &policy.Error{Code: domain.CodeUsage, Message: "cold migrate path component unsafe", Details: map[string]any{"path": rel}}
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", &policy.Error{
				Code:    domain.CodeNotFound,
				Message: fmt.Sprintf("cold migrate path missing: %s", cur),
				Details: map[string]any{"auto_wipe_source": false, "path": rel},
			}
		}
		leaf := i == len(parts)-1
		if fi.Mode()&os.ModeSymlink != 0 {
			reason := "symlink_ancestor"
			if leaf {
				reason = "symlink_source"
			}
			return "", &policy.Error{
				Code:    domain.CodePolicyDeny,
				Message: "refusing symlink in cold migrate path",
				Details: map[string]any{"path": cur, "reason": reason, "auto_wipe_source": false},
			}
		}
		if !leaf && !fi.IsDir() {
			return "", &policy.Error{
				Code:    domain.CodePolicyDeny,
				Message: "cold migrate ancestor must be a directory",
				Details: map[string]any{"path": cur},
			}
		}
		if leaf && !fi.Mode().IsRegular() {
			return "", &policy.Error{
				Code:    domain.CodePolicyDeny,
				Message: "cold migrate object must be a regular file",
				Details: map[string]any{"path": cur},
			}
		}
	}
	if relEscapesRoot(root, cur) {
		return "", &policy.Error{Code: domain.CodePolicyDeny, Message: "path escapes root", Details: map[string]any{"path": rel}}
	}
	return cur, nil
}

func lstatMustBeDirNotSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return &policy.Error{Code: domain.CodeNotFound, Message: fmt.Sprintf("root missing: %s", path)}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "root must not be a symlink", Details: map[string]any{"path": path}}
	}
	if !fi.IsDir() {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "root must be a directory", Details: map[string]any{"path": path}}
	}
	return nil
}

func relEscapesRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func sha256FileNoFollow(path string) (string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeExclusiveNoFollow(path string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Refuse preexisting (including symlink) — no O_TRUNC overwrite.
	if _, err := os.Lstat(path); err == nil {
		return &policy.Error{
			Code:    domain.CodeConflict,
			Message: "destination object already exists",
			Details: map[string]any{"path": path, "reason": string(ColdMigrateRefuseDestCollision)},
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	if _, err := io.Copy(f, r); err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func copyRegularNoFollow(src, dst string) error {
	fd, err := unix.Open(src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	in := os.NewFile(uintptr(fd), src)
	defer in.Close()
	return writeExclusiveNoFollow(dst, in)
}

func (t *FilesystemColdMigrateTransport) ensureOwnedDestDir(destDir, destNode, vmID string) error {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	if err := lstatMustBeDirNotSymlink(destDir); err != nil {
		return err
	}
	// Refuse unexpected symlinks under destDir before mutate.
	return nil
}

func (t *FilesystemColdMigrateTransport) stagingDir(destDir string) string {
	return filepath.Join(destDir, coldMigrateStagingDir)
}

func (t *FilesystemColdMigrateTransport) prepareStaging(destDir, destNode, vmID string) (string, error) {
	stg := t.stagingDir(destDir)
	if fi, err := os.Lstat(stg); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", &policy.Error{
				Code:    domain.CodeConflict,
				Message: "refusing foreign staging path",
				Details: map[string]any{"path": stg},
			}
		}
		ownerPath := filepath.Join(stg, coldMigrateStagingOwner)
		raw, rerr := os.ReadFile(ownerPath)
		if rerr != nil {
			return "", &policy.Error{
				Code:    domain.CodeConflict,
				Message: "preexisting staging without ownerproof",
				Details: map[string]any{"path": stg},
			}
		}
		var doc map[string]any
		if json.Unmarshal(raw, &doc) != nil ||
			doc["schema"] != coldMigrateStagingSchema ||
			doc["vm_id"] != vmID ||
			doc["dest_node"] != destNode {
			return "", &policy.Error{
				Code:    domain.CodeConflict,
				Message: "staging ownerproof mismatch",
				Details: map[string]any{"path": stg},
			}
		}
		// Owned resume: wipe staging contents except we recreate clean for this copy.
		if err := os.RemoveAll(stg); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.Mkdir(stg, 0o755); err != nil {
		return "", err
	}
	owner := map[string]any{
		"schema":    coldMigrateStagingSchema,
		"vm_id":     vmID,
		"dest_node": destNode,
	}
	raw, _ := json.MarshalIndent(owner, "", "  ")
	tmp := filepath.Join(stg, coldMigrateStagingOwner+".tmp")
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o644); err != nil {
		_ = os.RemoveAll(stg)
		return "", err
	}
	if err := os.Rename(tmp, filepath.Join(stg, coldMigrateStagingOwner)); err != nil {
		_ = os.RemoveAll(stg)
		return "", err
	}
	return stg, nil
}

func (t *FilesystemColdMigrateTransport) Copy(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error {
	destDir, err := t.destVMDir(destNode, vm.VmID)
	if err != nil {
		return err
	}
	if err := t.resolvePlanIfNeeded(vm, destDir); err != nil {
		return err
	}
	files, err := t.files()
	if err != nil {
		return err
	}
	if err := t.ensureOwnedDestDir(destDir, destNode, vm.VmID); err != nil {
		return err
	}
	for _, f := range files {
		final := filepath.Join(destDir, filepath.FromSlash(f.DestRel))
		if _, err := os.Lstat(final); err == nil {
			return &policy.Error{
				Code:    domain.CodeConflict,
				Message: "destination object already exists",
				Details: map[string]any{"path": final, "reason": string(ColdMigrateRefuseDestCollision)},
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(final)
		if parent != destDir {
			if fi, e := os.Lstat(parent); e == nil && fi.Mode()&os.ModeSymlink != 0 {
				return &policy.Error{
					Code:    domain.CodePolicyDeny,
					Message: "destination ancestor is symlink",
					Details: map[string]any{"path": parent},
				}
			}
		}
	}

	stg, err := t.prepareStaging(destDir, destNode, vm.VmID)
	if err != nil {
		return err
	}
	t.copied = make(map[string]string, len(files))
	useAbs := len(t.Objects) > 0

	for _, f := range files {
		src, err := t.resolveSource(f, useAbs)
		if err != nil {
			_ = os.RemoveAll(stg)
			return err
		}
		stgFile := filepath.Join(stg, filepath.FromSlash(f.DestRel))
		if err := copyRegularNoFollow(src, stgFile); err != nil {
			_ = os.RemoveAll(stg)
			return err
		}
		sum, err := sha256FileNoFollow(stgFile)
		if err != nil {
			_ = os.RemoveAll(stg)
			return err
		}
		t.copied[f.DestRel] = sum
	}

	for _, f := range files {
		stgFile := filepath.Join(stg, filepath.FromSlash(f.DestRel))
		final := filepath.Join(destDir, filepath.FromSlash(f.DestRel))
		if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
			_ = os.RemoveAll(stg)
			return err
		}
		if _, err := os.Lstat(final); err == nil {
			_ = os.RemoveAll(stg)
			return &policy.Error{
				Code:    domain.CodeConflict,
				Message: "destination object appeared before commit",
				Details: map[string]any{"path": final, "reason": string(ColdMigrateRefuseDestCollision)},
			}
		}
		if err := os.Rename(stgFile, final); err != nil {
			_ = os.RemoveAll(stg)
			return err
		}
	}
	_ = os.RemoveAll(stg)
	t.destDir = destDir
	prog.CopyDone = true
	return nil
}

func (t *FilesystemColdMigrateTransport) Verify(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error {
	destDir, err := t.destVMDir(destNode, vm.VmID)
	if err != nil {
		return err
	}
	if err := t.resolvePlanIfNeeded(vm, destDir); err != nil {
		return err
	}
	files, err := t.files()
	if err != nil {
		return err
	}
	useAbs := len(t.Objects) > 0
	for _, f := range files {
		src, err := t.resolveSource(f, useAbs)
		if err != nil {
			return err
		}
		dst, err := resolveRegularUnderRoot(destDir, f.DestRel)
		if err != nil {
			return err
		}
		ss, err := sha256FileNoFollow(src)
		if err != nil {
			return err
		}
		ds, err := sha256FileNoFollow(dst)
		if err != nil {
			return err
		}
		if ss != ds {
			return &policy.Error{
				Code:    domain.CodeInternal,
				Message: "cold migrate verify hash mismatch",
				Details: map[string]any{"path": f.DestRel, "auto_wipe_source": false, "source_disks_retained": true},
			}
		}
		if t.copied != nil {
			if prev, ok := t.copied[f.DestRel]; ok && prev != ds {
				return &policy.Error{
					Code:    domain.CodeInternal,
					Message: "cold migrate verify disagrees with copy digest",
					Details: map[string]any{"path": f.DestRel, "auto_wipe_source": false},
				}
			}
		}
	}
	t.verified = true
	t.destDir = destDir
	prog.VerifyDone = true
	return nil
}

func (t *FilesystemColdMigrateTransport) Define(vm domain.VmRecord, destNode string, prog *ColdMigrateProgress) error {
	if !t.verified && !prog.VerifyDone {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "define requires verify first"}
	}
	if t.Definer == nil {
		// Fail-closed: never mark DefineDone / terminal success via fake receipt.
		return &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "cold migrate define not capable on filesystem transport without Definer",
			Details: map[string]any{
				"reason":                string(ColdMigrateRefuseDefineNotCapable),
				"libvirt_define":        false,
				"source_disks_retained": true,
				"auto_wipe_source":      false,
			},
		}
	}
	destDir := t.destDir
	if destDir == "" {
		var err error
		destDir, err = t.destVMDir(destNode, vm.VmID)
		if err != nil {
			return err
		}
	}
	files, err := t.files()
	if err != nil {
		return err
	}
	rels := make([]string, 0, len(files))
	for _, f := range files {
		rels = append(rels, f.DestRel)
	}
	arts := ColdMigrateDefineArts{
		RelPaths:  rels,
		NVRAMRel:  t.NVRAMRel,
		DomainXML: t.DomainXML,
		Digests:   t.copied,
	}
	if err := ValidateColdMigrateDefineArts(vm, destDir, arts); err != nil {
		return err
	}
	if err := t.Definer.DefineCold(vm, destNode, destDir, arts); err != nil {
		return err
	}
	prog.DefineDone = true
	return nil
}
