package libvirtbackend

import (
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"golang.org/x/sys/unix"
)

func importedIdentity(st os.FileInfo) string {
	if v, ok := st.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", v.Dev, v.Ino)
	}
	return ""
}
func importedDirectory(fd int, s ImportedBackupSource, root bool) error {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 || (st.Uid != s.RootUID && (root || st.Uid != 0)) {
		return fmt.Errorf("unsafe imported backup directory")
	}
	if root && fmt.Sprintf("%d:%d", st.Dev, st.Ino) != s.RootIdentity {
		return fmt.Errorf("imported DATA root identity changed")
	}
	return nil
}
func openImportedRoot(s ImportedBackupSource) (int, error) {
	if s.Validate() != nil {
		return -1, fmt.Errorf("invalid imported DATA scope")
	}
	resolved, err := filepath.EvalSymlinks(s.Root)
	if err != nil || resolved != s.Root {
		return -1, fmt.Errorf("imported DATA root absent or symlinked")
	}
	fd, err := unix.Open(s.Root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err = importedDirectory(fd, s, true); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// Walk beneath the pinned root through owned non-writable directory FDs.
// Neither a symlinked ancestor nor basename replacement can redirect raw IO.
func openImportedFile(s ImportedBackupSource, path, identity string) (*os.File, os.FileInfo, error) {
	if !s.contains(path) || !importedFileIdentity.MatchString(identity) {
		return nil, nil, fmt.Errorf("unbound imported file path/identity")
	}
	parts := strings.Split(strings.TrimPrefix(path, s.Root+"/"), "/")
	if len(parts) > 32 {
		return nil, nil, fmt.Errorf("imported path exceeds depth bound")
	}
	dir, err := openImportedRoot(s)
	if err != nil {
		return nil, nil, err
	}
	defer func() { unix.Close(dir) }()
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(dir, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, nil, fmt.Errorf("imported parent unavailable or symlinked")
		}
		if err = importedDirectory(next, s, false); err != nil {
			unix.Close(next)
			return nil, nil, err
		}
		unix.Close(dir)
		dir = next
	}
	fd, err := unix.Openat(dir, parts[len(parts)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || (v.Uid != 0 && v.Uid != s.RootUID) || v.Nlink != 1 || importedIdentity(st) != identity || st.Size() <= 0 || st.Size() == math.MaxInt64 {
		f.Close()
		return nil, nil, fmt.Errorf("imported file owner/type/identity differs")
	}
	return f, st, nil
}
func importedFileStamp(st os.FileInfo) (string, string) {
	v := st.Sys().(*syscall.Stat_t)
	return strconv.FormatInt(st.ModTime().UnixNano(), 10), fmt.Sprintf("%d.%09d", v.Ctim.Sec, v.Ctim.Nsec)
}
func importedFileMetadata(s ImportedBackupSource, path, identity, role, format, backing string, capacity int64) (executor.BackupSourceFile, error) {
	f, st, err := openImportedFile(s, path, identity)
	if err != nil {
		return executor.BackupSourceFile{}, err
	}
	f.Close()
	m, c := importedFileStamp(st)
	return executor.BackupSourceFile{Identity: identity, SourcePath: path, Role: role, Format: format, PhysicalBytes: st.Size(), CapacityBytes: capacity, Modified: m, Changed: c, BackingPath: backing}, nil
}
func importedStampMatches(st os.FileInfo, want executor.BackupSourceFile) bool {
	m, c := importedFileStamp(st)
	return importedIdentity(st) == want.Identity && st.Size() == want.PhysicalBytes && m == want.Modified && c == want.Changed
}
func importedCopyExact(r io.Reader, w io.Writer, size int64) error {
	if _, err := io.CopyN(w, r, size); err != nil {
		return err
	}
	var extra [1]byte
	n, err := r.Read(extra[:])
	if n != 0 || err != io.EOF {
		return fmt.Errorf("imported file grew or read status unknown")
	}
	return nil
}
func readImportedFileBytes(s ImportedBackupSource, want executor.BackupSourceFile, w io.Writer) error {
	if want.PhysicalBytes <= 0 || want.PhysicalBytes == math.MaxInt64 || w == nil {
		return fmt.Errorf("invalid imported raw size/sink")
	}
	f, st, err := openImportedFile(s, want.SourcePath, want.Identity)
	if err != nil {
		return err
	}
	defer f.Close()
	if !importedStampMatches(st, want) {
		return fmt.Errorf("imported raw preimage changed")
	}
	h := sha256.New()
	if err = importedCopyExact(f, io.MultiWriter(w, h), want.PhysicalBytes); err != nil {
		return err
	}
	after, err := f.Stat()
	if err != nil || !importedStampMatches(after, want) {
		return fmt.Errorf("imported raw source changed during read")
	}
	// Independently reopen the named pinned inode and rehash; retained partial
	// output never becomes a successful receipt on any mismatch.
	verify, st, err := openImportedFile(s, want.SourcePath, want.Identity)
	if err != nil {
		return err
	}
	defer verify.Close()
	if !importedStampMatches(st, want) {
		return fmt.Errorf("imported raw source replaced before rehash")
	}
	second := sha256.New()
	if err = importedCopyExact(verify, second, want.PhysicalBytes); err != nil {
		return err
	}
	last, err := verify.Stat()
	if err != nil || !importedStampMatches(last, want) || string(h.Sum(nil)) != string(second.Sum(nil)) {
		return fmt.Errorf("independent imported source rehash failed")
	}
	return nil
}
