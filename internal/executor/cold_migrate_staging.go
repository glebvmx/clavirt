package executor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
	"golang.org/x/sys/unix"
)

const migrationPrivateStaging = ".migration-staging"

// A local ready receipt is not a journal transfer/definition/cutover receipt.
// Manifest order is dependencies first. Source SHA remains distinct from SHA of
// the private image after its backing filename has changed.
type ColdMigrateStagingReceipt = store.MigrationStagingReceipt

// StagePreparedColdMigration can only make private local copies under the
// original live source fence. It neither uploads bytes nor changes VM ownership.
// The daemon migration gate remains closed until durable orchestration is ready.
func (e *Executor) StagePreparedColdMigration(ctx context.Context, opID string) (out ColdMigrateStagingReceipt, err error) {
	return e.stagePreparedColdMigration(ctx, opID, false)
}

func (e *Executor) stagePreparedColdMigration(ctx context.Context, opID string, ownerHeld bool) (out ColdMigrateStagingReceipt, err error) {
	if e.ColdMigrateRuntimeDisabled || e.ColdMigrateNodes == nil || e.ImportSource == nil || e.ColdMigrateDefinitionSourceGuard == nil {
		return out, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseTransportRequired)})
	}
	b, err := e.authorizedMigrationBinding(opID)
	if err != nil {
		return out, err
	}
	c := e.ColdMigrateNodes
	if err = c.Validate(); err != nil {
		return out, err
	}
	if b.SourceNode != c.Source.ID || b.SourceHostUUID != c.Source.HostUUID || b.DestNode != c.Destination.ID || b.DestHostUUID != c.Destination.HostUUID || b.DestRoot != c.Destination.StorageRoot || b.DestPool != c.Destination.StoragePool {
		return out, migrationOwnershipError("staging config differs from sealed node binding")
	}
	if !ownerHeld {
		e.liveMu.Lock()
		if _, live := e.liveOps[opID]; live {
			e.liveMu.Unlock()
			return out, &policy.Error{Code: domain.CodeConflict, Message: "migration owner is still executing"}
		}
		if e.liveOps == nil {
			e.liveOps = map[string]struct{}{}
		}
		e.liveOps[opID] = struct{}{}
		e.liveMu.Unlock()
		defer e.endLive(opID)
	}
	if err = e.Store.CheckMigrationPreparation(opID, b); err != nil {
		return out, err
	}
	defer func() {
		if err != nil {
			_, _ = e.Store.BlockMigrationPreparation(opID)
		}
	}()
	vm, err := e.Store.GetVM(b.VmID)
	if err != nil {
		return out, err
	}
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.Store.CheckMigrationPreparation(opID, b); err != nil {
			return err
		}
		return e.ColdMigrateDefinitionSourceGuard(vm, b)
	}
	if err = guard(); err != nil {
		return out, err
	}
	if err = e.checkPreparedMigrationDestination(b); err != nil {
		return out, err
	}
	p, err := importvm.Discover(ctx, *e.ImportSource, b.LibvirtUUID)
	if err != nil {
		return out, err
	}
	out, found, err := e.Store.MigrationStaging(opID)
	if err != nil {
		return out, err
	}
	if found {
		abandoned, err := e.Store.MigrationAttemptIsAbandoned(opID, out.Manifest.Namespace)
		if err != nil {
			return out, err
		}
		if abandoned {
			if filepath.Dir(out.Directory) != filepath.Join(e.GCRoot, migrationPrivateStaging) {
				return out, migrationOwnershipError("replacement staging root changed")
			}
			oldNS := out.Manifest.Namespace
			if err = e.requireRecoveryDestinationAbsent(b); err != nil {
				return out, err
			}
			out, err = stageColdMigration(ctx, e.GCRoot, opID, b, p, qemuMigrationImages{}, guard)
			if err != nil {
				return out, err
			}
			if err = guard(); err != nil {
				return out, err
			}
			if err = e.requireRecoveryDestinationAbsent(b); err != nil {
				return out, err
			}
			err = e.Store.RecordMigrationStagingReplacement(opID, b, oldNS, out)
			return out, err
		}
		if err = verifyMigrationStaging(ctx, e.GCRoot, opID, b, p, out); err != nil {
			return out, err
		}
		return out, guard()
	}
	out, err = stageColdMigration(ctx, e.GCRoot, opID, b, p, qemuMigrationImages{}, guard)
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	err = e.Store.RecordMigrationStaging(opID, b, out)
	return out, err
}

type migrationImageTools interface {
	Rebase(context.Context, string, string, string) error
	Compare(context.Context, string, string, string) error
	Probe(context.Context, string, string) (importvm.ImageInfo, error)
}
type qemuMigrationImages struct{}

func (qemuMigrationImages) Rebase(ctx context.Context, path, backing, format string) error {
	// -F remains supported by old and new QEMU; -B is new in >10.0.
	return runMigrationImage(ctx, "rebase", "-u", "-f", "qcow2", "-F", format, "-b", backing, path)
}
func (qemuMigrationImages) Compare(ctx context.Context, source, staged, format string) error {
	// Compare guest-visible bytes, not allocation layouts; equal virtual sizes
	// are checked separately by Probe. Never force-share an active writer.
	return runMigrationImage(ctx, "compare", "-q", "-f", format, "-F", format, source, staged)
}
func (qemuMigrationImages) Probe(ctx context.Context, path, format string) (importvm.ImageInfo, error) {
	return importvm.ProbeImage(ctx, path, format)
}
func runMigrationImage(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "qemu-img", args...)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("migration private image %s failed", args[0])
	}
	return nil
}

func stageColdMigration(ctx context.Context, root, opID string, b store.MigrationBinding, p importvm.Preview, tools migrationImageTools, guard func() error) (out ColdMigrateStagingReceipt, err error) {
	if err = b.Validate(); err != nil {
		return out, err
	}
	if guard == nil || tools == nil {
		return out, fmt.Errorf("staging source/fence guard and image tools required")
	}
	var plan ColdMigratePlan
	if err = json.Unmarshal(b.Plan, &plan); err != nil {
		return out, err
	}
	// Seal the entire supplied fresh inventory, including inode/mtime and image
	// chains, against the original source fingerprint before any file effects.
	fingerprint := p.Fingerprint
	p.Fingerprint = ""
	previewJSON, err := json.Marshal(p)
	p.Fingerprint = fingerprint
	if err != nil || shaText(string(previewJSON)) != fingerprint || fingerprint != plan.SourceFingerprint || !p.Supported || p.State != "shutoff" {
		return out, migrationOwnershipError("staging inventory differs from sealed source")
	}
	vm := domain.VmRecord{VmID: b.VmID, Name: b.Name, LibvirtName: plan.Name, LibvirtUUID: b.LibvirtUUID, NodeID: b.SourceNode}
	fresh, err := ColdMigratePlanFromInventory(vm, p, plan.DomainXML)
	if err != nil {
		return out, err
	}
	// The executor's repeated source guard independently recomputes network
	// evidence. This local file/inventory recheck retains the sealed metadata.
	fresh.Networks = plan.Networks
	actual, err := json.Marshal(fresh)
	if err != nil || shaText(string(actual)) != b.PlanSHA256 {
		return out, migrationOwnershipError("staging plan changed")
	}
	files := map[string]ColdMigrateFile{}
	facts := map[string]importvm.File{}
	objects := map[string]string{}
	var nonce [8]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	namespace := opID + "-" + hex.EncodeToString(nonce[:])
	for _, f := range p.Files {
		facts[f.Path] = f
	}
	for _, f := range plan.Files {
		name, err := ColdMigrateDestinationObject(b.VmID, namespace, f.DestRel)
		if err != nil {
			return out, err
		}
		files[f.SourceAbs], objects[f.SourceAbs] = f, name
	}
	images, order, err := migrationImageOrder(p, files)
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	parent, err := migrationStageParent(root)
	if err != nil {
		return out, err
	}
	var space unix.Statfs_t
	if err = unix.Statfs(parent, &space); err != nil {
		return out, err
	}
	if space.Bsize <= 0 || uint64(plan.TransferBytes)/uint64(space.Bsize) >= uint64(space.Bavail) {
		return out, fmt.Errorf("insufficient local bytes for private migration staging")
	}
	dir, err := os.MkdirTemp(parent, namespace+"-")
	if err != nil {
		return out, err
	}
	// Retain failed private attempts. No source unlink, partial overwrite or
	// generic cleanup; the future journal consumer must record/select this path.
	out = ColdMigrateStagingReceipt{Schema: 1, Directory: dir, Manifest: ColdMigrateTransferManifest{OperationID: opID, PlanSHA256: b.PlanSHA256, Namespace: namespace}, SourceSHA256: map[string]string{}}
	for _, f := range plan.Files {
		if err = guard(); err != nil {
			return out, err
		}
		sum, err := copyMigrationSource(ctx, facts[f.SourceAbs], filepath.Join(dir, objects[f.SourceAbs]))
		if err != nil {
			return out, err
		}
		out.SourceSHA256[f.DestRel] = sum
	}
	for _, source := range order {
		im := images[source]
		if im.BackingFilename == "" {
			continue
		}
		back := migrationBackingPath(im)
		if err = guard(); err != nil {
			return out, err
		}
		if err = tools.Rebase(ctx, filepath.Join(dir, objects[source]), objects[back], images[back].Format); err != nil {
			return out, err
		}
	}
	// Every image, including hidden bases, must retain its original virtual size
	// and resolve only to its copied dependency before guest-visible comparison.
	for _, source := range order {
		im := images[source]
		path := filepath.Join(dir, objects[source])
		got, err := tools.Probe(ctx, path, im.Format)
		if err != nil {
			return out, err
		}
		wantBacking := ""
		if im.BackingFilename != "" {
			wantBacking = objects[migrationBackingPath(im)]
		}
		if got.Filename != path || got.Format != im.Format || got.VirtualSize != im.VirtualSize || got.BackingFilename != wantBacking || (wantBacking != "" && got.BackingFormat != im.BackingFormat) {
			return out, migrationOwnershipError("staged image metadata differs from copied chain")
		}
	}
	compared := map[string]bool{}
	for _, d := range p.Disks {
		if len(d.Chain) == 0 || compared[d.Chain[0].Filename] {
			continue
		}
		im := d.Chain[0]
		compared[im.Filename] = true
		if err = guard(); err != nil {
			return out, err
		}
		if err = tools.Compare(ctx, im.Filename, filepath.Join(dir, objects[im.Filename]), im.Format); err != nil {
			return out, err
		}
	}
	// Rehash source after all transformations/comparisons: an unchanged size or
	// mtime alone is not evidence that the copied source bytes stayed unchanged.
	for _, f := range plan.Files {
		fact := facts[f.SourceAbs]
		sum, _, err := hashMigrationFile(ctx, f.SourceAbs, &fact)
		if err != nil {
			return out, err
		}
		if sum != out.SourceSHA256[f.DestRel] {
			return out, migrationOwnershipError("source bytes changed during private staging")
		}
	}
	// Upload dependencies before images; NVRAM is an independent final object.
	for _, f := range plan.Files {
		if f.Role == "nvram" {
			order = append(order, f.SourceAbs)
		}
	}
	for _, source := range order {
		path := filepath.Join(dir, objects[source])
		sum, size, err := hashMigrationFile(ctx, path, nil)
		if err != nil {
			return out, err
		}
		out.Manifest.Files = append(out.Manifest.Files, ColdMigrateTransferredFile{Rel: files[source].DestRel, Size: size, SHA256: sum})
		f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return out, err
		}
		err = f.Sync()
		cerr := f.Close()
		if err != nil {
			return out, err
		}
		if cerr != nil {
			return out, cerr
		}
	}
	if _, _, _, err = definitionPlan(b, opID, out.Manifest); err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return out, err
	}
	if err = writeMigrationReady(filepath.Join(dir, "STAGING.json"), raw); err != nil {
		return out, err
	}
	for _, path := range []string{dir, parent, root} {
		d, err := openMigrationPath(path, true)
		if err != nil {
			return out, err
		}
		err = d.Sync()
		_ = d.Close()
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func migrationBackingPath(im importvm.ImageInfo) string {
	if filepath.IsAbs(im.BackingFilename) {
		return filepath.Clean(im.BackingFilename)
	}
	return filepath.Join(filepath.Dir(im.Filename), im.BackingFilename)
}
func migrationImageOrder(p importvm.Preview, files map[string]ColdMigrateFile) (map[string]importvm.ImageInfo, []string, error) {
	images := map[string]importvm.ImageInfo{}
	for _, d := range p.Disks {
		for _, im := range d.Chain {
			f, ok := files[im.Filename]
			if !ok || f.Role == "nvram" || (im.Format != "raw" && im.Format != "qcow2") || im.VirtualSize <= 0 || strings.Contains(im.BackingFilename, ":") || (im.Format == "raw" && im.BackingFilename != "") {
				return nil, nil, fmt.Errorf("unsupported staged image dependency")
			}
			if old, ok := images[im.Filename]; ok && old != im {
				return nil, nil, fmt.Errorf("ambiguous staged image metadata")
			}
			images[im.Filename] = im
		}
	}
	var order []string
	states := map[string]int{}
	var visit func(string, int) error
	visit = func(path string, depth int) error {
		if states[path] == 2 {
			return nil
		}
		if states[path] == 1 || depth > 16 {
			return fmt.Errorf("staged backing cycle/depth")
		}
		im, ok := images[path]
		if !ok {
			return fmt.Errorf("missing staged backing dependency")
		}
		states[path] = 1
		if im.BackingFilename != "" {
			back := migrationBackingPath(im)
			if images[back].Format != im.BackingFormat {
				return fmt.Errorf("staged backing format mismatch")
			}
			if err := visit(back, depth+1); err != nil {
				return err
			}
		}
		states[path] = 2
		order = append(order, path)
		return nil
	}
	for _, f := range p.Files {
		if _, ok := files[f.Path]; ok && f.Role != "nvram" {
			if err := visit(f.Path, 0); err != nil {
				return nil, nil, err
			}
		}
	}
	return images, order, nil
}

// Resolve each component by directory FD, refusing symlinks even if an ancestor
// changes between inspection and open. The caller owns the returned descriptor.
func openMigrationPath(path string, directory bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("non-canonical migration path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if i < len(parts)-1 || directory {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, part, flags, 0)
		_ = unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	f := os.NewFile(uintptr(fd), path)
	st, err := f.Stat()
	if err != nil || (!directory && !st.Mode().IsRegular()) {
		_ = f.Close()
		return nil, fmt.Errorf("migration path is not regular")
	}
	return f, nil
}
func migrationStageParent(root string) (string, error) {
	f, err := openMigrationPath(root, true)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode().Perm()&0022 != 0 || !migrationTrustedOwner(st) {
		return "", fmt.Errorf("staging storage root is not trusted")
	}
	err = unix.Mkdirat(int(f.Fd()), migrationPrivateStaging, 0700)
	if err != nil && err != unix.EEXIST {
		return "", err
	}
	path := filepath.Join(root, migrationPrivateStaging)
	p, err := openMigrationPath(path, true)
	if err != nil {
		return "", err
	}
	defer p.Close()
	st, err = p.Stat()
	if err != nil {
		return "", err
	}
	native, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(native.Uid) != os.Geteuid() || st.Mode().Perm() != 0700 {
		return "", fmt.Errorf("migration staging parent must be private and owned by daemon")
	}
	return path, nil
}
func migrationFileFact(st os.FileInfo, f importvm.File) error {
	native, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || fmt.Sprintf("%d:%d", native.Dev, native.Ino) != f.Identity || st.Size() != f.Size || st.ModTime().UnixNano() != f.ModifiedNS {
		return migrationOwnershipError("source file identity/size/mtime changed")
	}
	return nil
}

type migrationContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r migrationContextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}
func copyMigrationSource(ctx context.Context, fact importvm.File, dest string) (string, error) {
	source, err := openMigrationPath(fact.Path, false)
	if err != nil {
		return "", err
	}
	defer source.Close()
	st, err := source.Stat()
	if err != nil {
		return "", err
	}
	if err = migrationFileFact(st, fact); err != nil {
		return "", err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(migrationContextReader{ctx, source}, fact.Size))
	if err != nil {
		return "", err
	}
	var extra [1]byte
	extraN, extraErr := source.Read(extra[:])
	if n != fact.Size || extraN != 0 || extraErr != io.EOF {
		return "", fmt.Errorf("source byte count changed during copy")
	}
	st, err = source.Stat()
	if err != nil {
		return "", err
	}
	if err = migrationFileFact(st, fact); err != nil {
		return "", err
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func hashMigrationFile(ctx context.Context, path string, fact *importvm.File) (string, int64, error) {
	f, err := openMigrationPath(path, false)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if fact != nil {
		if err = migrationFileFact(st, *fact); err != nil {
			return "", 0, err
		}
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(migrationContextReader{ctx, f}, st.Size()))
	if err != nil {
		return "", 0, err
	}
	after, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	var extra [1]byte
	extraN, extraErr := f.Read(extra[:])
	if n != st.Size() || after.Size() != st.Size() || after.ModTime() != st.ModTime() || !os.SameFile(st, after) || extraN != 0 || extraErr != io.EOF {
		return "", 0, fmt.Errorf("migration file changed during hash")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
func writeMigrationReady(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}
