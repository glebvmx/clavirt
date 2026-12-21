//go:build linux && libvirt

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The systemd ExecStop invokes the same owner executable. pidfd fixes the
// target identity even if the main process exits and its PID is reused.
func systemdHostShutdownStop(mainPID string) error {
	pid, err := strconv.Atoi(mainPID)
	if err != nil || pid < 2 {
		return fmt.Errorf("systemd MAINPID is missing or invalid")
	}
	return systemdHostShutdownStopPID(pid, func() (string, error) {
		return logindShutdownState(context.Background())
	}, func() {
		writeHostConsole("Clavirt: Waiting for logind shutdown state. Retrying in 5s")
		time.Sleep(5 * time.Second)
	})
}

func logindShutdownState(parent context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/busctl", "--system", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PreparingForShutdown").Output()
	if err != nil {
		return "", fmt.Errorf("query logind shutdown state: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func systemdHostShutdownStopPID(pid int, shutdownState func() (string, error), retryWait func()) error {
	if pid < 2 {
		return fmt.Errorf("invalid owner PID")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("open owner pidfd: %w", err)
	}
	defer unix.Close(fd)
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return fmt.Errorf("host shutdown helper executable unavailable: %w", err)
	}
	owner, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil || !os.SameFile(self, owner) {
		return fmt.Errorf("host shutdown helper does not match the owner executable")
	}
	for {
		state, err := shutdownState()
		if err == nil && state == "b false" {
			return nil
		}
		if err == nil && state == "b true" {
			break
		}
		fmt.Fprintf(os.Stderr, "host shutdown waiting for logind state %q: %v\n", state, err)
		retryWait()
	}
	if err := unix.PidfdSendSignal(fd, syscall.SIGUSR1, nil, 0); err != nil {
		return fmt.Errorf("signal owner: %w", err)
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(fds, -1)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("wait for owner: %w", err)
		}
		if fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
			return nil
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return fmt.Errorf("wait for owner failed")
		}
	}
}
