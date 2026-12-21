package qual

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ValidateInheritedExclusive requires an already-held flock on this exact open
// file description. A free file, foreign inode, or separate FD to a locked inode
// is not a lease. The caller must keep fd open through its last possible effect.
func ValidateInheritedExclusive(path string, fd *os.File) error {
	if fd == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("exact inherited owner lock required")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	own, err := fd.Stat()
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !os.SameFile(st, own) || !ok || int(sys.Uid) != os.Geteuid() || sys.Nlink != 1 {
		return fmt.Errorf("inherited owner lock identity differs")
	}
	probe, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer probe.Close()
	pst, err := probe.Stat()
	if err != nil || !os.SameFile(st, pst) {
		return fmt.Errorf("owner lock changed during validation")
	}
	err = syscall.Flock(int(probe.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		syscall.Flock(int(probe.Fd()), syscall.LOCK_UN)
		return fmt.Errorf("owner lock was free")
	}
	if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
		return err
	}
	if err = syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("descriptor does not hold owner lock")
	}
	return nil
}
