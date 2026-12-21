//go:build libvirt && clavirt_break_glass

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/httpserver"
)

// Set by the protected internal build job.
var emergencyRetirementCommit string

func loadEmergencyRetirement() (func(*httpserver.Server) error, error) {
	path := os.Getenv("CLAVIRT_RETIREMENT_GRANT")
	digest := os.Getenv("CLAVIRT_RETIREMENT_GRANT_SHA256")
	if path == "" && digest == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) || os.Geteuid() != 0 || len(digest) != 64 || len(emergencyRetirementCommit) != 40 {
		return nil, fmt.Errorf("invalid emergency GC build or grant path")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, fmt.Errorf("emergency GC grant must be a root-owned 0600 regular file")
	}
	const maxGrantBytes = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(file, maxGrantBytes+1))
	sum := sha256.Sum256(raw)
	if err != nil || len(raw) > maxGrantBytes || hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("emergency GC grant digest differs")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var grant httpserver.EmergencyRetirementGrant
	if err := decoder.Decode(&grant); err != nil || decoder.Decode(new(any)) != io.EOF ||
		grant.Commit != emergencyRetirementCommit || time.Until(grant.Expires) <= 0 || time.Until(grant.Expires) > time.Hour {
		return nil, fmt.Errorf("invalid, mismatched or expired emergency GC grant")
	}
	return func(server *httpserver.Server) error {
		ctx, cancel := context.WithDeadline(context.Background(), grant.Expires)
		defer cancel()
		return server.RunEmergencyRetirement(ctx, grant, digest)
	}, nil
}
