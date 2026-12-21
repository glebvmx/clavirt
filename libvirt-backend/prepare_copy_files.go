package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

type copyNode interface {
	executor.ColdMigrateDefinitionNode
	CheckCapacity(int64) error
	Source() importvm.Source
	NetworkXML(string, string) (string, error)
}

// File effects are exclusive creates only. Unknown/partial files are retained;
// verification-only resume never overwrites, truncates, copies or defines again.
// Explicit definition recovery verifies retained files and observes absence before
// defining; it never rewrites files and verifies a present definition unchanged.
func runCopyNode(ctx context.Context, p CopyProfile, method, op string, n copyNode) (importvm.Preview, error) {
	var zero importvm.Preview
	if err := p.Validate(); err != nil {
		return zero, err
	}
	b := p.Binding()
	vm := b.VM
	id, err := n.Identity()
	if err != nil || id != p.Source.ColdMigrateNodeIdentity {
		return zero, fmt.Errorf("copy target identity differs")
	}
	if method != "copy-preview" && method != "copy-prepare" && method != "copy-verify" && method != "copy-recover-definition" {
		return zero, fmt.Errorf("copy method invalid")
	}
	if method != "copy-preview" {
		if !copyOp.MatchString(op) {
			return zero, fmt.Errorf("copy operation invalid")
		}
		lock, err := os.OpenFile(filepath.Join(p.Source.Root, ".copy-"+vm.LibvirtUUID+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
		if err != nil {
			return zero, err
		}
		defer lock.Close()
		if err = copyRegular(lock, false, uint32(os.Geteuid())); err != nil {
			return zero, err
		}
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			return zero, fmt.Errorf("copy worker lock held")
		}
		defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	}
	paths := []string{}
	for _, f := range p.Files {
		paths = append(paths, f.Path)
	}
	for _, f := range vm.Volumes {
		paths = append(paths, f.Path)
	}
	source := n.Source()
	isolate := func() error {
		_, err := importvm.CheckRestoreIsolation(ctx, source, vm.LibvirtUUID, vm.Name, paths)
		return err
	}
	if err = isolate(); err != nil {
		return zero, err
	}
	// Inputs must be private readonly regular files with a closed QEMU graph.
	for _, f := range p.Files {
		if err = verifyCopyFile(ctx, source, f.Path, f, true); err != nil {
			return zero, err
		}
	}
	planned := source
	planned.Lookup = func(u string) (string, string, error) {
		if u != vm.LibvirtUUID {
			return "", "", fmt.Errorf("copy UUID differs")
		}
		return vm.Name, "shutoff", nil
	}
	planned.XML = func(string) (string, error) { return p.DomainXML, nil }
	preview, err := importvm.Discover(ctx, planned, vm.LibvirtUUID)
	if err != nil || !preview.Supported {
		return zero, fmt.Errorf("copy proposed resource profile unsupported")
	}
	if len(preview.Disks) != 2 || len(preview.Disks[0].Chain) != 1 || len(preview.Disks[1].Chain) != 1 || preview.Firmware != "bios" {
		return zero, fmt.Errorf("copy requires two closed BIOS file resources")
	}
	// Allow exactly the two source files and the trusted host emulator. Discovery
	// must not admit serial log files, RNG files, NVRAM or other host resources.
	for _, f := range preview.Files {
		if f.Path != p.Files[0].Path && f.Path != p.Files[1].Path && f.Role != "host_emulator" {
			return zero, fmt.Errorf("copy contains additional resource")
		}
	}
	facts, err := executor.CollectColdMigrateNetworks(p.DomainXML, n.NetworkXML)
	if err != nil {
		return zero, err
	}
	ready := func(text string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := n.CheckNetworks(facts); err != nil {
			return err
		}
		return n.CheckRuntime(text)
	}
	if err = ready(p.DomainXML); err != nil {
		return zero, err
	}
	obs, err := n.Observe(vm.LibvirtUUID, vm.Name)
	if err != nil {
		return zero, err
	}
	if method != "copy-verify" && method != "copy-recover-definition" {
		if obs.Present {
			return zero, fmt.Errorf("copy identity exists")
		}
		for _, f := range vm.Volumes {
			if _, err := os.Lstat(f.Path); !os.IsNotExist(err) {
				return zero, fmt.Errorf("copy target already exists or unknown")
			}
		}
	}
	if method == "copy-preview" {
		return preview, nil
	}
	text, err := p.definition(op)
	if err != nil {
		return zero, err
	}
	if method == "copy-prepare" {
		if err = n.CheckCapacity(p.Files[0].Bytes + p.Files[1].Bytes); err != nil {
			return zero, err
		}
		for i, f := range p.Files {
			if err = writeCopyFile(ctx, f, vm.Volumes[i].Path); err != nil {
				return zero, err
			}
		}
	}
	for i, f := range p.Files {
		if err = verifyCopyFile(ctx, source, vm.Volumes[i].Path, f, false); err != nil {
			return zero, err
		}
	}
	// Recheck sources after IO; a read/hash success alone never proves stability.
	for _, f := range p.Files {
		if err = verifyCopyFile(ctx, source, f.Path, f, true); err != nil {
			return zero, err
		}
	}
	if err = isolate(); err != nil {
		return zero, err
	}
	if err = ready(text); err != nil {
		return zero, err
	}
	if method == "copy-prepare" || method == "copy-recover-definition" {
		obs, err = n.Observe(vm.LibvirtUUID, vm.Name)
		if err != nil {
			return zero, err
		}
		if obs.Present {
			if method != "copy-recover-definition" {
				return zero, fmt.Errorf("copy identity changed before define")
			}
			// A lost define reply is reconciled, never redefined. The common final
			// verifier below checks exact operation/profile ownership and OFF state.
		} else {
			u, err := n.DefineOnly(text)
			if err != nil {
				return zero, err
			}
			if u != vm.LibvirtUUID {
				return zero, fmt.Errorf("defined copy UUID differs")
			}
		}
	}
	obs, err = n.Observe(vm.LibvirtUUID, vm.Name)
	if err != nil || !obs.Present || obs.UUID != vm.LibvirtUUID || obs.Name != vm.Name || obs.State != "shutoff" || obs.Autostart || obs.AutostartOnce {
		return zero, fmt.Errorf("copy is not persistent off/no-autostart")
	}
	if err = store.CompareRestoreDefinitionXML(text, obs.XML); err != nil {
		return zero, err
	}
	actual, err := importvm.Discover(ctx, source, vm.LibvirtUUID)
	if err != nil || !actual.Supported {
		return zero, fmt.Errorf("defined copy inventory unavailable")
	}
	if err = isolate(); err != nil {
		return zero, err
	}
	return actual, nil
}

func copyRegular(f *os.File, readonly bool, uid uint32) error {
	s, err := f.Stat()
	if err != nil {
		return err
	}
	owner, ok := s.Sys().(*syscall.Stat_t)
	if !ok || !s.Mode().IsRegular() || owner.Uid != uid || owner.Nlink != 1 || s.Mode().Perm()&0077 != 0 || readonly && s.Mode().Perm()&0222 != 0 {
		return fmt.Errorf("copy file must be private, exclusive and owned")
	}
	return nil
}
func openCopyFile(path string, readonly bool, uid uint32) (*os.File, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, fmt.Errorf("copy path is missing or symlinked")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err = copyRegular(f, readonly, uid); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func copyDigest(ctx context.Context, f *os.File, size int64) (string, error) {
	before, err := f.Stat()
	if err != nil || before.Size() != size {
		return "", fmt.Errorf("copy size differs")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return "", err
		}
		n, e := f.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > size {
				return "", fmt.Errorf("copy input grew")
			}
			h.Write(buf[:n])
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", e
		}
	}
	after, err := f.Stat()
	if err != nil || total != size || !os.SameFile(before, after) || before.ModTime() != after.ModTime() || after.Size() != size {
		return "", fmt.Errorf("copy input changed")
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
func verifyCopyFile(ctx context.Context, src importvm.Source, path string, pin CopyInput, readonly bool) error {
	uid := uint32(os.Geteuid())
	if readonly {
		uid = pin.OwnerUID
	}
	f, err := openCopyFile(path, readonly, uid)
	if err != nil {
		return err
	}
	defer f.Close()
	sha, err := copyDigest(ctx, f, pin.Bytes)
	if err != nil || sha != pin.SHA256 {
		return fmt.Errorf("copy bytes differ from pinned input")
	}
	info, err := src.ImageInfo(ctx, path, pin.Format)
	if err != nil || info.Format != pin.Format || info.VirtualSize != pin.VirtualBytes || info.BackingFilename != "" || info.BackingFormat != "" {
		return fmt.Errorf("copy image graph/virtual size differs")
	}
	s, err := os.Stat(path)
	fd, fe := f.Stat()
	if err != nil || fe != nil || !os.SameFile(s, fd) {
		return fmt.Errorf("copy path changed")
	}
	return nil
}
func writeCopyFile(ctx context.Context, pin CopyInput, target string) error {
	in, err := openCopyFile(pin.Path, true, pin.OwnerUID)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		n, e := in.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > pin.Bytes {
				return fmt.Errorf("copy source grew")
			}
			h.Write(buf[:n])
			if _, err = out.Write(buf[:n]); err != nil {
				return err
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
	}
	if total != pin.Bytes || fmt.Sprintf("%x", h.Sum(nil)) != pin.SHA256 {
		return fmt.Errorf("copy input changed during transfer")
	}
	if err = out.Sync(); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
