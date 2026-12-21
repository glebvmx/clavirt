package libvirtbackend

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	"golang.org/x/sys/unix"
)

// Explicit internal opt-in. Creates LOCAL disposable candidates only. No upload,
// remote domain mutation, source write or ownership promotion capability.
func NewColdRestoreTargetArtifacts(source executor.ColdMigrateDestination, host executor.ColdMigrateNodeIdentity, archiveRoot, workDirectory, stagingRoot string, worker ColdMigrationWorkerConfig) (executor.ColdRestoreArtifactProvider, error) {
	provider, err := NewColdRestoreArtifacts(source, host, archiveRoot, workDirectory, worker)
	if err != nil {
		return nil, err
	}
	dir, err := archiveOpenRoot(stagingRoot)
	if err != nil {
		return nil, err
	}
	dir.Close()
	if pathsOverlap(stagingRoot, archiveRoot) || pathsOverlap(stagingRoot, workDirectory) {
		return nil, fmt.Errorf("restore target staging overlaps archive/work directory")
	}
	p := provider.(*restoreArtifactProvider)
	p.stagingRoot = stagingRoot
	return p, nil
}
func pathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
func (l *restoreArtifactLease) PrepareTarget(ctx context.Context, id string, a store.RestoreArtifactReceipt, g func() error) (store.RestoreTargetReceipt, error) {
	var r store.RestoreTargetReceipt
	if l.closed || l.provider.stagingRoot == "" {
		return r, fmt.Errorf("restore target preparation unavailable")
	}
	if err := a.Validate(l.binding); err != nil {
		return r, err
	}
	if l.binding.CurrentOwner.SourceVM.LibvirtName != l.binding.CapturedSource.SourceVM.LibvirtName {
		return r, fmt.Errorf("restore target rename unsupported")
	}

	ctx, cancel := context.WithTimeout(ctx, l.provider.timeout)
	defer cancel()
	r, err := l.stageTargetFiles(ctx, id, a, g)
	if err != nil {
		return r, err
	}
	if err = r.Validate(id, l.binding, a); err != nil {
		return r, err
	}
	again, e := l.Verify(ctx, g)
	if e != nil {
		return r, e
	}
	if store.RestoreArtifactsSHA256(again) != store.RestoreArtifactsSHA256(a) {
		return r, fmt.Errorf("restore artifacts changed during target staging")
	}
	return r, archiveGuard(ctx, g)
}

// File-only helper is also exercised against actual lab archives. Without a
// current-owner lease its result cannot pass store receipt validation/adoption.
func (l *restoreArtifactLease) stageTargetFiles(ctx context.Context, id string, a store.RestoreArtifactReceipt, g func() error) (store.RestoreTargetReceipt, error) {
	var r store.RestoreTargetReceipt
	if l.closed || l.provider.stagingRoot == "" {
		return r, fmt.Errorf("restore target staging unavailable")
	}
	if err := archiveGuard(ctx, g); err != nil {
		return r, err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return r, err
	}
	ns := id + "-" + hex.EncodeToString(nonce[:])
	if _, err := (store.MigrationTransferManifest{Namespace: ns}).NamespaceKey(id); err != nil {
		return r, err
	}
	parent, err := archiveOpenRoot(l.provider.stagingRoot)
	if err != nil {
		return r, err
	}
	defer parent.Close()
	if pathsOverlap(parent.Name(), a.Directory) || pathsOverlap(parent.Name(), l.provider.archive.target.Root) {
		return r, fmt.Errorf("unsafe restore target staging root")
	}
	directory, err := os.MkdirTemp(parent.Name(), ns+"-")
	if err != nil {
		return r, err
	}
	if err = archiveSamePath(parent); err != nil {
		return r, err
	}
	var budget uint64 = 64 << 20
	for _, f := range a.Files {
		if f.Bytes > 0 {
			if uint64(f.Bytes) > ^uint64(0)-budget {
				return r, fmt.Errorf("restore staging budget overflow")
			}
			budget += uint64(f.Bytes)
		}
	}
	var space unix.Statfs_t
	if err = unix.Fstatfs(int(parent.Fd()), &space); err != nil {
		return r, err
	}
	if uint64(space.Bavail)*uint64(space.Bsize) < budget {
		return r, fmt.Errorf("insufficient restore staging capacity")
	}
	dir, err := archiveOpenRoot(directory)
	if err != nil {
		return r, err
	}
	l.targetDirs = append(l.targetDirs, dir)
	if err = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return r, err
	}
	source := l.provider.archive.node
	nodeID, hostUUID, storageRoot, storagePool := source.ID, source.HostUUID, source.StorageRoot, source.StoragePool
	if dest := l.provider.recoveryDestination; dest != nil {
		nodeID, hostUUID, storageRoot, storagePool = dest.NodeID, dest.HostUUID, dest.Root, dest.Pool
	}
	r = store.RestoreTargetReceipt{Schema: 1, OperationID: id, Namespace: ns, ArtifactsSHA256: store.RestoreArtifactsSHA256(a), NodeID: nodeID, HostUUID: hostUUID, Root: storageRoot, Pool: storagePool, Directory: directory}
	var proof archiveProof
	if err = archiveReadJSON(l.archive, "OWNERPROOF.json", &proof); err != nil {
		return r, err
	}
	r.CapturedDomainXML = proof.Source.DomainXML
	objects := map[string]archiveObject{}
	for _, o := range proof.Objects {
		objects[o.Path] = o
	}
	names := map[string]string{}
	for _, f := range a.Files {
		if f.Role == "domain_xml" || f.Role == "network_xml" {
			continue
		}
		name, e := store.MigrationDestinationObject(proof.Binding.SourceVM.VmID, ns, f.WorkPath)
		if e != nil {
			return r, e
		}
		names[f.WorkPath] = name
	}
	paths := map[string]string{}
	for _, f := range a.Files {
		if f.Role == "domain_xml" || f.Role == "network_xml" {
			continue
		}
		if err = archiveGuard(ctx, g); err != nil {
			return r, err
		}
		o, ok := objects[f.ArchivePath]
		if !ok || o.SourcePath == "" {
			return r, fmt.Errorf("restore target missing source mapping")
		}
		in, e := archiveChild(l.work, f.WorkPath, false)
		if e != nil {
			return r, e
		}
		if e = verifyRestoreFile(ctx, l.work, f.WorkPath, in, f.Bytes, f.SHA256); e != nil {
			in.Close()
			return r, e
		}
		fd, e := unix.Openat(int(dir.Fd()), names[f.WorkPath], unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e != nil {
			in.Close()
			return r, e
		}
		out := os.NewFile(uintptr(fd), names[f.WorkPath])
		_, e = in.Seek(0, 0)
		var copied int64
		if e == nil {
			copied, e = io.Copy(out, &archiveContextReader{ctx: ctx, r: io.LimitReader(in, f.Bytes+1)})
		}
		if e == nil && copied != f.Bytes {
			e = fmt.Errorf("restore staging copy size changed")
		}
		if e == nil {
			e = out.Sync()
		}
		closeErr := out.Close()
		if e == nil {
			e = closeErr
		}
		in.Close()
		if e != nil {
			return r, e
		}
		r.Files = append(r.Files, store.RestoreTargetFile{WorkPath: f.WorkPath, SourcePath: o.SourcePath, Name: names[f.WorkPath], Role: f.Role, Format: f.Format, VirtualSize: f.VirtualSize, BackingName: names[f.BackingWorkPath]})
		paths[o.SourcePath] = filepath.Join(storageRoot, names[f.WorkPath])
	}
	// Only fresh private copies are rebased, after every dependency was copied.
	for i := range r.Files {
		f := &r.Files[i]
		file := filepath.Join(directory, f.Name)
		if f.BackingName != "" {
			backFormat := ""
			for _, back := range r.Files {
				if back.Name == f.BackingName {
					backFormat = back.Format
				}
			}
			cmd := exec.CommandContext(ctx, "qemu-img", "rebase", "-u", "-f", f.Format, "-F", backFormat, "-b", f.BackingName, file)
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			if err = cmd.Run(); err != nil {
				return r, fmt.Errorf("restore target private rebase failed: %w", err)
			}
		}
		opened, e := archiveChild(dir, f.Name, false)
		if e != nil {
			return r, e
		}
		if e = opened.Sync(); e != nil {
			opened.Close()
			return r, e
		}
		stat, e := opened.Stat()
		if e == nil {
			f.Bytes = stat.Size()
			f.SHA256, e = archiveFileHash(ctx, opened)
		}
		opened.Close()
		if e != nil {
			return r, e
		}
	}
	r.DomainXML, err = executor.RestoreTargetDefinitionXML(r.CapturedDomainXML, paths, id, r.ArtifactsSHA256, store.RestoreTargetFilesSHA256(r))
	if err != nil {
		return r, err
	}
	r.DomainSHA256 = archiveHash([]byte(r.DomainXML))
	if err = dir.Sync(); err != nil {
		return r, err
	}
	if err = parent.Sync(); err != nil {
		return r, err
	}
	if err = l.verifyTargetFiles(ctx, a, r, g); err != nil {
		return r, err
	}
	return r, nil
}
func (l *restoreArtifactLease) VerifyTarget(ctx context.Context, a store.RestoreArtifactReceipt, r store.RestoreTargetReceipt, g func() error) error {
	if l.closed || l.provider.stagingRoot == "" {
		return fmt.Errorf("restore target verifier unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, l.provider.timeout)
	defer cancel()
	if err := r.Validate(r.OperationID, l.binding, a); err != nil {
		return err
	}
	if err := l.verifyTargetFiles(ctx, a, r, g); err != nil {
		return err
	}
	// Re-read source archive/work bytes AND native current-owner cold metadata.
	again, err := l.Verify(ctx, g)
	if err != nil {
		return err
	}
	if store.RestoreArtifactsSHA256(again) != store.RestoreArtifactsSHA256(a) {
		return fmt.Errorf("restore artifacts changed during target staging")
	}
	return archiveGuard(ctx, g)
}
func (l *restoreArtifactLease) verifyTargetFiles(ctx context.Context, a store.RestoreArtifactReceipt, r store.RestoreTargetReceipt, g func() error) error {
	if err := archiveGuard(ctx, g); err != nil {
		return err
	}
	source := l.provider.archive.node
	nodeID, hostUUID, storageRoot, storagePool := source.ID, source.HostUUID, source.StorageRoot, source.StoragePool
	if dest := l.provider.recoveryDestination; dest != nil {
		nodeID, hostUUID, storageRoot, storagePool = dest.NodeID, dest.HostUUID, dest.Root, dest.Pool
	}
	if filepath.Dir(r.Directory) != l.provider.stagingRoot || r.NodeID != nodeID || r.HostUUID != hostUUID || r.Pool != storagePool || r.Root != storageRoot {
		return fmt.Errorf("restore target configuration repinned")
	}
	dir, err := archiveOpenRoot(r.Directory)
	if err != nil {
		return err
	}
	// Existing candidates are shared-locked; a fresh candidate is already EX
	// locked by this same lease, so use the held descriptor in that case.
	held := false
	for _, d := range l.targetDirs {
		ds, _ := d.Stat()
		cs, _ := dir.Stat()
		if ds != nil && cs != nil && os.SameFile(ds, cs) {
			held = true
			break
		}
	}
	if held {
		defer dir.Close()
	} else {
		if err = unix.Flock(int(dir.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
			dir.Close()
			return err
		}
		l.targetDirs = append(l.targetDirs, dir)
	}
	// Paths used in XML come from the selected archive, never from a replayed
	// candidate alone. Otherwise swapped source labels could verify each image
	// but attach the wrong one to a guest disk after definition.
	var captured archiveProof
	if err = archiveReadJSON(l.archive, "OWNERPROOF.json", &captured); err != nil {
		return err
	}
	if r.CapturedDomainXML != captured.Source.DomainXML {
		return fmt.Errorf("restore target captured XML differs")
	}
	archived := map[string]archiveObject{}
	for _, f := range captured.Objects {
		archived[f.Path] = f
	}
	files := map[string]store.RestoreArtifactFile{}
	for _, f := range a.Files {
		files[f.WorkPath] = f
	}
	paths := map[string]string{}
	for _, f := range r.Files {
		if err = archiveGuard(ctx, g); err != nil {
			return err
		}
		opened, e := archiveChild(dir, f.Name, false)
		if e != nil {
			return e
		}
		e = verifyRestoreFile(ctx, dir, f.Name, opened, f.Bytes, f.SHA256)
		opened.Close()
		if e != nil {
			return e
		}
		info, e := l.provider.archive.probe(ctx, filepath.Join(r.Directory, f.Name), f.Format)
		if e != nil {
			return e
		}
		if info.Format != f.Format || info.VirtualSize != f.VirtualSize || info.BackingFilename != f.BackingName {
			return fmt.Errorf("restore target image graph differs")
		}
		if f.BackingName != "" {
			format := ""
			for _, back := range r.Files {
				if back.Name == f.BackingName {
					format = back.Format
				}
			}
			if info.BackingFormat != format {
				return fmt.Errorf("restore target backing format differs")
			}
		}
		w, ok := files[f.WorkPath]
		if !ok {
			return fmt.Errorf("restore target unknown work file")
		}
		origin, exists := archived[w.ArchivePath]
		if !exists || origin.SourcePath != f.SourcePath {
			return fmt.Errorf("restore target source mapping differs from archive")
		}

		if err = l.provider.compare(ctx, nil, filepath.Join(a.Directory, w.WorkPath), filepath.Join(r.Directory, f.Name), f.Format); err != nil {
			return err
		}
		// Comparison must not alter either candidate bytes or adopted work bytes.
		wf, e := archiveChild(l.work, w.WorkPath, false)
		if e != nil {
			return e
		}
		e = verifyRestoreFile(ctx, l.work, w.WorkPath, wf, w.Bytes, w.SHA256)
		wf.Close()
		if e != nil {
			return e
		}
		tf, e := archiveChild(dir, f.Name, false)
		if e != nil {
			return e
		}
		e = verifyRestoreFile(ctx, dir, f.Name, tf, f.Bytes, f.SHA256)
		tf.Close()
		if e != nil {
			return e
		}
		paths[f.SourcePath] = filepath.Join(r.Root, f.Name)
	}
	expected, e := executor.RestoreTargetDefinitionXML(r.CapturedDomainXML, paths, r.OperationID, r.ArtifactsSHA256, store.RestoreTargetFilesSHA256(r))
	if e != nil {
		return e
	}
	if expected != r.DomainXML || archiveHash([]byte(expected)) != r.DomainSHA256 {
		return fmt.Errorf("restore target definition differs")
	}
	if err = archiveSamePath(dir); err != nil {
		return err
	}
	return archiveGuard(ctx, g)
}

func verifyRestoreFile(ctx context.Context, dir *os.File, name string, f *os.File, size int64, hash string) error {
	if err := hashRestoreFile(ctx, dir, name, size, hash); err != nil {
		return err
	}
	return archiveSameFile(dir, name, f)
}
func archiveFileHash(ctx context.Context, f *os.File) (string, error) {
	if _, err := f.Seek(0, 0); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, &archiveContextReader{ctx, f}); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
