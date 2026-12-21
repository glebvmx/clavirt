package libvirtbackend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	"golang.org/x/sys/unix"
)

type restoreWorkFile struct {
	ArchivePath string `json:"archive_path"`
	WorkPath    string `json:"work_path"`
	Role        string `json:"role"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
}
type restoreWorkReceipt struct {
	OK               bool              `json:"ok"`
	Schema           string            `json:"schema"`
	Directory        string            `json:"directory"`
	BackupID         string            `json:"backup_id"`
	ManifestSHA256   string            `json:"manifest_sha256"`
	Source           json.RawMessage   `json:"source"`
	Objects          []restoreWorkFile `json:"objects"`
	ImagesCompared   []string          `json:"images_compared"`
	SourceVerified   bool              `json:"source_binding_verified"`
	ArchiveUnchanged bool              `json:"archive_unchanged"`
	Promoted         bool              `json:"promoted"`
	Booted           bool              `json:"guest_boot_verified"`
	DefinitionReady  bool              `json:"vm_definition_ready"`
	DRReady          bool              `json:"dr_ready_claimed"`
}
type restoreArtifactProvider struct {
	archive             *backupArchiveCollector
	recoveryDestination *store.RestoreRecoveryDestination // explicit local target metadata, never a source TLS endpoint
	archiveDirectory    string                            // explicit independently copied archive; empty uses historical root/generation
	workDirectory       string
	stagingRoot         string
	transferFactory     func(store.RestoreBinding, store.RestoreTargetReceipt) (restoreTransferNode, error)
	definitionWorker    *ColdMigrationWorkerConfig
	timeout             time.Duration
	compare             func(context.Context, []*os.File, string, string, string) error
}

// First native profile: archive is local and captured/current owner is the same
// configured TLS peer. Reads only; no copy/define/power/ownership callbacks.
func NewColdRestoreArtifacts(source executor.ColdMigrateDestination, host executor.ColdMigrateNodeIdentity, archiveRoot, workDirectory string, worker ColdMigrationWorkerConfig) (executor.ColdRestoreArtifactProvider, error) {
	backup, err := NewColdBackupCollector(source, host, archiveRoot, worker)
	if err != nil {
		return nil, err
	}
	work, err := archiveOpenRoot(workDirectory)
	if err != nil {
		return nil, err
	}
	work.Close()
	if workDirectory == archiveRoot || strings.HasPrefix(workDirectory, archiveRoot+"/") || strings.HasPrefix(archiveRoot, workDirectory+"/") {
		return nil, fmt.Errorf("archive/work directories overlap")
	}
	return &restoreArtifactProvider{archive: backup.(*backupArchiveCollector), workDirectory: workDirectory, timeout: worker.TransferTimeout, compare: compareRestoreImages}, nil
}
func (p *restoreArtifactProvider) SourceIdentity(ctx context.Context, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
	return p.archive.SourceIdentity(ctx, vm)
}

type restoreArtifactLease struct {
	provider            *restoreArtifactProvider
	binding             store.RestoreBinding
	root, archive, work *os.File
	currentMetadata     string
	targetDirs          []*os.File
	closed              bool
}

func (p *restoreArtifactProvider) Open(ctx context.Context, b store.RestoreBinding, guard func() error) (executor.ColdRestoreArtifactLease, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if err := archiveGuard(ctx, guard); err != nil {
		return nil, err
	}
	if b.Archive.Target != p.archive.target || b.CapturedSource.SourceVM.NodeID != p.archive.node.ID || b.CapturedSource.HostUUID != p.archive.node.HostUUID {
		return nil, fmt.Errorf("restore archive/historical node repinned")
	}
	current, err := p.archive.observe(ctx, b.CurrentOwner)
	if err != nil {
		return nil, err
	}
	l := &restoreArtifactLease{provider: p, binding: b, currentMetadata: current.MetadataSHA256}
	if err = l.openFiles(); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
func (l *restoreArtifactLease) openFiles() error {
	var err error
	if l.provider.archiveDirectory != "" {
		l.root, err = archiveOpenReadRoot(l.provider.archiveDirectory)
		if err == nil {
			l.archive, err = archiveOpenReadRoot(l.provider.archiveDirectory)
		}
	} else {
		l.root, err = archiveOpenRoot(l.provider.archive.target.Root)
		if err == nil {
			l.archive, err = archiveChild(l.root, l.binding.Archive.Generation, true)
		}
	}
	if err != nil {
		return err
	}
	l.work, err = archiveOpenRoot(l.provider.workDirectory)
	if err != nil {
		return err
	}
	a, _ := l.archive.Stat()
	w, _ := l.work.Stat()
	if a == nil || w == nil || os.SameFile(a, w) {
		return fmt.Errorf("restore directory alias")
	}
	for _, dir := range []*os.File{l.archive, l.work} {
		if err = unix.Flock(int(dir.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
			return fmt.Errorf("restore directory locked: %w", err)
		}
	}
	return nil
}

// Only explicit archive inputs accept immutable 0500 directories. Work roots
// and the legacy collector root remain strict; all walks still reject symlinks.
func (l *restoreArtifactLease) sameFilePath(f *os.File) error {
	if l.provider.archiveDirectory != "" && (f == l.root || f == l.archive) {
		return archiveSameReadPath(f)
	}
	return archiveSamePath(f)
}
func (l *restoreArtifactLease) Close() error {
	if l.closed {
		return nil
	}
	l.closed = true
	var first error
	for _, f := range append(l.targetDirs, l.work, l.archive, l.root) {
		if f != nil {
			if err := f.Close(); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}
func (l *restoreArtifactLease) Verify(ctx context.Context, guard func() error) (store.RestoreArtifactReceipt, error) {
	var out store.RestoreArtifactReceipt
	if l.closed {
		return out, fmt.Errorf("restore lease closed")
	}
	ctx, cancel := context.WithTimeout(ctx, l.provider.timeout)
	defer cancel()
	out, err := l.verifyFiles(ctx, guard)
	if err != nil {
		return out, err
	}
	current, err := l.provider.archive.observe(ctx, l.binding.CurrentOwner)
	if err != nil {
		return out, err
	}
	if current.MetadataSHA256 != l.currentMetadata {
		return out, fmt.Errorf("current owner changed during artifact verification")
	}
	out.CurrentMetadataSHA256 = current.MetadataSHA256
	if err = archiveGuard(ctx, guard); err != nil {
		return out, err
	}
	return out, out.Validate(l.binding)
}

// verifyFiles is also qualified separately against the real lab archive while
// current owner is active: file-only evidence, never a current-owner claim.
func (l *restoreArtifactLease) verifyFiles(ctx context.Context, guard func() error) (out store.RestoreArtifactReceipt, err error) {
	p, b := l.provider, l.binding
	if l.closed || l.archive == nil || l.work == nil {
		return out, fmt.Errorf("restore file lease absent")
	}
	if err = archiveGuard(ctx, guard); err != nil {
		return out, err
	}
	for _, f := range []*os.File{l.root, l.archive, l.work} {
		if err = l.sameFilePath(f); err != nil {
			return out, err
		}
	}
	if err = l.revalidateArchive(ctx, guard); err != nil {
		return out, err
	}
	if _, e := os.Lstat(filepath.Join(l.work.Name(), "FAILED.json")); e == nil {
		return out, fmt.Errorf("work attempt has a failure record")
	} else if !os.IsNotExist(e) {
		return out, e
	}
	raw, err := archiveRead(l.work, "COMPLETE.json")
	if err != nil {
		return out, err
	}
	var receipt restoreWorkReceipt
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&receipt); err != nil {
		return out, err
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return out, fmt.Errorf("work receipt trailing JSON")
	}
	var proof archiveProof
	if err = archiveReadJSON(l.archive, "OWNERPROOF.json", &proof); err != nil {
		return out, err
	}
	var gotSource any
	dec := json.NewDecoder(bytes.NewReader(receipt.Source))
	dec.UseNumber()
	if err = dec.Decode(&gotSource); err != nil {
		return out, err
	}
	expected, _ := archiveCanonical(archiveSource(proof))
	actual, _ := archiveCanonical(gotSource)
	if !receipt.OK || receipt.Schema != "clavirt-imported-vm-workcopies-v1" || receipt.Directory != l.work.Name() || receipt.BackupID != b.BackupOperationID || receipt.ManifestSHA256 != b.Archive.ManifestSHA256 || !receipt.SourceVerified || !receipt.ArchiveUnchanged || receipt.Promoted || receipt.Booted || receipt.DefinitionReady || receipt.DRReady || !bytes.Equal(expected, actual) || len(receipt.Objects) != len(proof.Objects) {
		return out, fmt.Errorf("work receipt/source binding differs")
	}
	objects := map[string]archiveObject{}
	paths := map[string]restoreWorkFile{}
	byWork := map[string]bool{}
	for _, o := range proof.Objects {
		objects[o.Path] = o
	}
	for _, w := range receipt.Objects {
		o, ok := objects[w.ArchivePath]
		if !ok || paths[w.ArchivePath].WorkPath != "" || byWork[w.WorkPath] || !archiveID.MatchString(w.WorkPath) || w.Role != o.Role || w.Bytes <= 0 || w.Bytes > o.Bytes+(16<<20) || len(w.SHA256) != 64 {
			return out, fmt.Errorf("work object mapping differs")
		}
		if o.BackingRel == "" && w.SHA256 != o.SHA256 {
			return out, fmt.Errorf("unmodified metadata/base/raw bytes differ from archive")
		}
		paths[w.ArchivePath] = w
		byWork[w.WorkPath] = true
	}
	images := map[string]bool{}
	for _, rel := range receipt.ImagesCompared {
		if images[rel] {
			return out, fmt.Errorf("duplicate work image proof")
		}
		images[rel] = true
	}
	out = store.RestoreArtifactReceipt{Schema: 1, BackupOperationID: b.BackupOperationID, Archive: b.Archive, Directory: l.work.Name(), WorkReceiptSHA256: archiveHash(raw)}
	for _, w := range receipt.Objects {
		o := objects[w.ArchivePath]
		if err = archiveGuard(ctx, guard); err != nil {
			return out, err
		}
		if err = hashRestoreFile(ctx, l.work, w.WorkPath, w.Bytes, w.SHA256); err != nil {
			return out, err
		}
		af, e := archiveChild(l.archive, o.Path, false)
		if e != nil {
			return out, e
		}
		wf, e := archiveChild(l.work, w.WorkPath, false)
		if e != nil {
			af.Close()
			return out, e
		}
		ast, _ := af.Stat()
		wst, _ := wf.Stat()
		af.Close()
		wf.Close()
		if ast == nil || wst == nil || os.SameFile(ast, wst) {
			return out, fmt.Errorf("work/archive inode alias")
		}
		file := store.RestoreArtifactFile{ArchivePath: o.Path, WorkPath: w.WorkPath, Role: o.Role, Format: o.Format, Bytes: w.Bytes, SHA256: w.SHA256}
		if o.SourcePath != "" {
			if !images[o.Path] {
				return out, fmt.Errorf("work image lacks comparison record")
			}
			delete(images, o.Path)
			info, e := p.archive.probe(ctx, filepath.Join(l.work.Name(), w.WorkPath), o.Format)
			if e != nil {
				return out, e
			}
			var capacity int64
			for _, f := range proof.Source.Files {
				if f.SourcePath == o.SourcePath {
					capacity = f.CapacityBytes
				}
			}
			back := ""
			if o.BackingRel != "" {
				back = paths[o.BackingRel].WorkPath
			}
			if info.Filename != filepath.Join(l.work.Name(), w.WorkPath) || info.Format != o.Format || info.VirtualSize != capacity || info.BackingFilename != back || (back != "" && info.BackingFormat != objects[o.BackingRel].Format) {
				return out, fmt.Errorf("work image virtual/backing metadata differs")
			}
			file.VirtualSize = info.VirtualSize
			file.BackingWorkPath = back
			var fds []*os.File
			graph, e := restoreArchiveGraph(l.archive, o.Path, objects, &fds, map[string]bool{})
			if e == nil {
				var encoded []byte
				encoded, e = json.Marshal(graph)
				if e == nil {
					e = p.compare(ctx, fds, "json:"+string(encoded), filepath.Join(l.work.Name(), w.WorkPath), o.Format)
				}
			}
			for _, f := range fds {
				f.Close()
			}
			if e != nil {
				return out, e
			}
		}
		out.Files = append(out.Files, file)
	}
	if len(images) != 0 {
		return out, fmt.Errorf("work comparison has unknown images")
	}
	// Rehash AFTER qemu/probes: a local receipt is not proof of current bytes.
	for _, w := range receipt.Objects {
		if err = archiveGuard(ctx, guard); err != nil {
			return out, err
		}
		if err = hashRestoreFile(ctx, l.work, w.WorkPath, w.Bytes, w.SHA256); err != nil {
			return out, err
		}
	}
	again, err := archiveRead(l.work, "COMPLETE.json")
	if err != nil {
		return out, err
	}
	if !bytes.Equal(raw, again) {
		return out, fmt.Errorf("work receipt changed during verification")
	}
	if err = l.revalidateArchive(ctx, guard); err != nil {
		return out, err
	}
	for _, f := range []*os.File{l.root, l.archive, l.work} {
		if err = l.sameFilePath(f); err != nil {
			return out, err
		}
	}
	return out, archiveGuard(ctx, guard)
}

func hashRestoreFile(ctx context.Context, dir *os.File, name string, size int64, expected string) error {
	f, err := archiveChild(dir, name, false)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(&archiveContextReader{ctx, f}, size+1))
	if err != nil {
		return err
	}
	if n != size || fmt.Sprintf("%x", h.Sum(nil)) != expected {
		return fmt.Errorf("restore work object bytes differ")
	}
	return archiveSameFile(dir, name, f)
}
func restoreArchiveGraph(dir *os.File, rel string, objects map[string]archiveObject, fds *[]*os.File, seen map[string]bool) (map[string]any, error) {
	o, ok := objects[rel]
	if !ok || seen[rel] || len(seen) >= 16 {
		return nil, fmt.Errorf("restore archive graph invalid")
	}
	seen[rel] = true
	f, err := archiveChild(dir, rel, false)
	if err != nil {
		return nil, err
	}
	*fds = append(*fds, f)
	graph := map[string]any{"driver": o.Format, "file": map[string]any{"driver": "file", "filename": fmt.Sprintf("/proc/self/fd/%d", len(*fds)+2)}}
	if o.Format == "qcow2" {
		graph["backing"] = nil
		if o.BackingRel != "" {
			graph["backing"], err = restoreArchiveGraph(dir, o.BackingRel, objects, fds, seen)
		}
	}
	return graph, err
}
func compareRestoreImages(ctx context.Context, fds []*os.File, reference, work, format string) error {
	cmd := exec.CommandContext(ctx, "qemu-img", "compare", "-q", "-F", format, reference, work)
	cmd.ExtraFiles = fds
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("restore guest-visible compare failed: %w", err)
	}
	return ctx.Err()
}

func (l *restoreArtifactLease) revalidateArchive(ctx context.Context, g func() error) error {
	b := l.binding
	if l.provider.archiveDirectory != "" {
		return l.provider.archive.revalidateDirectory(ctx, b.BackupOperationID, b.CapturedSource, b.Archive, l.archive, g, false)
	}
	return l.provider.archive.revalidate(ctx, b.BackupOperationID, b.CapturedSource, b.Archive, g, false)
}
