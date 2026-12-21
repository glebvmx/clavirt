// Package fssecure enforces owner-only modes for staff secrets and the platform DB.
//
// Boundary (honest): checks apply to one pathname component opened with
// O_NOFOLLOW on a file descriptor (fstat/fchmod/read). The parent directory
// must be trusted — after we close the FD, SQLite (and any later open) resolve
// the path again and could be redirected if an untrusted party can rename
// entries in the parent. Sidecar files (-wal/-shm/-journal) are NOT covered by
// the primary-file check.
package fssecure

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// RequireOwnerOnly opens path with O_NOFOLLOW|O_NONBLOCK, requires a regular
// file owned by the effective UID with mode&0077==0, then closes. It does not
// follow symlinks, does not chmod, and does not read contents.
func RequireOwnerOnly(path string) error {
	f, err := openNoFollow(path, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = inspectOwnerOnly(f, path, false)
	return err
}

// LockOwnerOnlyFile takes a non-blocking flock in a trusted parent directory.
func LockOwnerOnlyFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := inspectOwnerOnly(f, path, false)
	if err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
			err = fmt.Errorf("lock file must have one link")
		}
	}
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// ReadOwnerOnlyFile opens path (O_NOFOLLOW|O_NONBLOCK), verifies regular +
// euid owner + owner-only mode on that FD, then reads from the same FD.
// Errors never include file contents.
func ReadOwnerOnlyFile(path string) ([]byte, error) {
	f, err := openNoFollow(path, os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("token file not private: %w", err)
	}
	defer f.Close()
	if _, err := inspectOwnerOnly(f, path, false); err != nil {
		return nil, fmt.Errorf("token file not private: %w", err)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("cannot read token file: %w", err)
	}
	return raw, nil
}

// EnsurePrivateDBFile creates a new primary DB file at 0600, or hardens an
// existing regular file to 0600 via fchmod on an O_NOFOLLOW FD.
//
// Token secrets must use ReadOwnerOnlyFile / RequireOwnerOnly — never this
// harden path. Does not claim protection for -wal/-shm/-journal sidecars.
func EnsurePrivateDBFile(path string) error {
	f, err := openNoFollow(path, os.O_RDWR)
	if err == nil {
		defer f.Close()
		if _, err := inspectOwnerOnly(f, path, true /*allowLooseMode*/); err != nil {
			return fmt.Errorf("db file not private: %w", err)
		}
		// fchmod on the open FD — never Chmod(path) after Stat (symlink/TOCTOU).
		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("db file not private: %w", err)
		}
		if _, err := inspectOwnerOnly(f, path, false); err != nil {
			return fmt.Errorf("db file not private: %w", err)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("db file not private: %w", err)
	}
	return createOwnerOnlyFile(path)
}

func createOwnerOnlyFile(path string) error {
	// O_EXCL: refuse if a symlink/name already exists. O_NOFOLLOW for defense in depth.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return fmt.Errorf("db file not private: %w", err)
	}
	defer f.Close()
	if _, err := inspectOwnerOnly(f, path, false); err != nil {
		return fmt.Errorf("db file not private: %w", err)
	}
	return nil
}

func openNoFollow(path string, flags int) (*os.File, error) {
	return os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// inspectOwnerOnly fstats the FD. requireRegular; euid ownership; unless
// allowLooseMode, mode&0077 must be 0. Returns the FileInfo for callers.
func inspectOwnerOnly(f *os.File, path string, allowLooseMode bool) (os.FileInfo, error) {
	fi, err := f.Stat() // fstat
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: must be a regular file, got %s", path, fi.Mode().Type().String())
	}
	uid, ok := fileUID(fi)
	if !ok {
		return nil, fmt.Errorf("%s: cannot determine owner uid", path)
	}
	if int(uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s: owner uid %d != euid %d", path, uid, os.Geteuid())
	}
	perm := fi.Mode().Perm()
	if !allowLooseMode && perm&0o077 != 0 {
		return nil, fmt.Errorf("%s: must be owner-only (mode&0077==0), got %#o", path, perm)
	}
	return fi, nil
}

func fileUID(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return uint32(st.Uid), true
}
