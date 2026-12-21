package qual

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
)

// ExclusiveLock holds an flock for the process lifetime (until Unlock).
type ExclusiveLock struct {
	path string
	f    *os.File
}

// AcquireExclusive creates/opens path and takes LOCK_EX|LOCK_NB.
// Caller must keep the returned lock alive for the whole runner lifetime.
func AcquireExclusive(path string) (*ExclusiveLock, error) {
	if path == "" {
		return nil, fmt.Errorf("lock path required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("lock dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock open: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("exclusive lock busy: %s", path)
	}
	return &ExclusiveLock{path: path, f: f}, nil
}

func (l *ExclusiveLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Fd returns the underlying descriptor (for session env handoff / tests).
func (l *ExclusiveLock) Fd() int {
	if l == nil || l.f == nil {
		return -1
	}
	fd := int(l.f.Fd())
	runtime.KeepAlive(l.f)
	return fd
}

// BindSessionEnv exports G4_MUTATE_SESSION_FD + supervisor PID for this process.
func (l *ExclusiveLock) BindSessionEnv(supervisorPID int) error {
	if l == nil || l.f == nil {
		return fmt.Errorf("nil lock")
	}
	if err := os.Setenv(EnvSessionFD, strconv.Itoa(l.Fd())); err != nil {
		return err
	}
	return os.Setenv(EnvSupervisorPID, strconv.Itoa(supervisorPID))
}

func (l *ExclusiveLock) Unlock() error {
	if l == nil || l.f == nil {
		return nil
	}
	// Close our descriptor only. LOCK_UN would also unlock an inherited open
	// file description while an isolated worker still owns its descriptor.
	// The kernel releases flock after the last inherited descriptor closes.
	err := l.f.Close()
	l.f = nil
	return err
}

// ProbeExclusive attempts to acquire then immediately release.
// Used by preflight only — does NOT protect a future runner.
func ProbeExclusive(path string) error {
	l, err := AcquireExclusive(path)
	if err != nil {
		return err
	}
	return l.Unlock()
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	if err == syscall.EPERM {
		return true
	}
	return false
}

// RequireSessionAdmission proves the process holds the canonical mutate session
// flock via G4_MUTATE_SESSION_FD. Foreign lockfiles fail (fstat dev/ino vs
// SessionLockPath). Must run BEFORE backend open (and before runner/backend locks).
func RequireSessionAdmission() error {
	raw := os.Getenv(EnvSessionFD)
	if raw == "" {
		return fmt.Errorf("LOCK_REQUIRED: %s missing — run under g4_mutate_supervise.py", EnvSessionFD)
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 0 {
		return fmt.Errorf("LOCK_REQUIRED: invalid %s=%q", EnvSessionFD, raw)
	}
	var fdStat syscall.Stat_t
	if err := syscall.Fstat(fd, &fdStat); err != nil {
		return fmt.Errorf("LOCK_REQUIRED: session FD fstat: %w", err)
	}
	path := SessionLockPath()
	pf, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("LOCK_REQUIRED: open canonical session path %s: %w", path, err)
	}
	defer pf.Close()
	info, err := pf.Stat()
	if err != nil {
		return fmt.Errorf("LOCK_REQUIRED: stat canonical session path: %w", err)
	}
	pst, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("LOCK_REQUIRED: unsupported stat type for %s", path)
	}
	if fdStat.Dev != pst.Dev || fdStat.Ino != pst.Ino {
		return fmt.Errorf("LOCK_REQUIRED: session FD is not canonical %s (foreign lockfile)", path)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("LOCK_REQUIRED: session FD not held exclusive: %w", err)
	}
	supRaw := os.Getenv(EnvSupervisorPID)
	if supRaw == "" {
		return fmt.Errorf("LOCK_REQUIRED: %s missing — run under g4_mutate_supervise.py", EnvSupervisorPID)
	}
	spid, err := strconv.Atoi(supRaw)
	if err != nil {
		return fmt.Errorf("LOCK_REQUIRED: bad %s", EnvSupervisorPID)
	}
	if !pidAlive(spid) {
		return fmt.Errorf("LOCK_REQUIRED: supervisor pid %d is dead — refusing to continue", spid)
	}
	return nil
}
