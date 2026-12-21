//go:build go1.27

package projectpki

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

const renewalWindow = 30 * 24 * time.Hour

// Renew prepares and selects a complete set while the project owner is
// stopped. The caller must restart and verify the actual listeners afterwards.
func renew(root, ownerLock string, now time.Time) (bool, error) {
	private := filepath.Join(root, "private")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || trustedDirectory(private) != nil || ownerLock != filepath.Join(private, "project.db.owner.lock") {
		return false, errors.New("renewal requires the canonical project owner lock")
	}
	ownerUnlock, err := fssecure.LockOwnerOnlyFile(ownerLock)
	if err != nil {
		return false, err
	}
	defer ownerUnlock()
	return RenewOwnedProject(root, now)
}

// RenewOwnedProject is used by the daemon under its existing lifetime owner
// lock after admission and background workers have drained.
func RenewOwnedProject(root string, now time.Time) (bool, error) {
	private := filepath.Join(root, "private")
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return false, err
	}
	defer unlock()
	dir := filepath.Join(private, "pki")
	if err := trustedDirectory(dir); err != nil {
		return false, err
	}
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return false, err
	}
	var state projectState
	if json.Unmarshal(raw, &state) != nil || state.Project != filepath.Base(root) || state.Mode != "managed" || !state.validIdentity() || len(state.IPs) == 0 || len(state.IPs) > 2 {
		return false, errors.New("renew requires initialized managed PKI")
	}
	marker, err := fssecure.ReadOwnerOnlyFile(filepath.Join(private, "pki.initialized"))
	if err != nil || string(marker) != state.Project+"\n" {
		return false, errors.New("project PKI marker differs")
	}
	caDir := filepath.Join(dir, "ca")
	ca, err := parseRoot(filepath.Join(caDir, "root.pem"))
	if err != nil || rootFingerprint(ca) != state.CAFingerprint {
		return false, errors.New("pinned CA unavailable")
	}
	if err := checkKey(filepath.Join(caDir, "root.key"), ca); err != nil {
		return false, err
	}
	profile, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "tls-profile.json"))
	if err != nil || string(profile) != state.profile() {
		return false, errors.New("PQC profile differs")
	}
	current, err := currentGeneration(dir)
	if err != nil {
		return false, err
	}
	if err := checkActiveRoot(private, state, filepath.Base(current)); err != nil {
		return false, err
	}
	due := false
	for i := range state.IPs {
		leafDir := filepath.Join(current, fmt.Sprintf("api-%d", i+1))
		der, err := readPEM(filepath.Join(leafDir, "leaf.pem"), "CERTIFICATE")
		if err != nil {
			return false, err
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return false, err
		}
		if err := checkEndpoint(leafDir, state.identity(i), ca, leaf.NotBefore.Add(time.Second)); err != nil {
			return false, err
		}
		if !leaf.NotAfter.After(now.Add(renewalWindow)) {
			due = true
		}
	}
	if !due {
		return false, nil
	}
	n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(current), "generation-"))
	if err != nil || n <= 0 || n >= 1000000000 {
		return false, errors.New("invalid PKI generation counter")
	}
	next := fmt.Sprintf("generation-%d", n+1)
	candidate := filepath.Join(dir, next)
	if _, err := os.Lstat(candidate); os.IsNotExist(err) {
		if err := newDirectory(candidate); err != nil {
			return false, err
		}
		if err := issueGeneration(candidate, state, caDir, ca, now); err != nil {
			return false, err
		}
	} else if err != nil {
		return false, err
	}
	if err := trustedDirectory(candidate); err != nil {
		return false, err
	}
	for i := range state.IPs {
		if err := checkEndpoint(filepath.Join(candidate, fmt.Sprintf("api-%d", i+1)), state.identity(i), ca, now); err != nil {
			return false, fmt.Errorf("pending renewal requires recovery: %w", err)
		}
	}
	link := filepath.Join(dir, "current.pending")
	if err := os.Symlink(next, link); err != nil {
		old, readErr := os.Readlink(link)
		if readErr != nil || old != next {
			return false, errors.New("conflicting pending PKI publication")
		}
	}
	if err := syncDirectory(dir); err != nil {
		return false, err
	}
	if err := os.Rename(link, filepath.Join(dir, "current")); err != nil {
		return false, err
	}
	return true, syncDirectory(dir)
}

func RunRenew(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("pki-renew", flag.ContinueOnError)
	f.SetOutput(stderr)
	root := f.String("project-root", "", "canonical project storage root")
	ownerLock := f.String("owner-lock", "", "canonical project owner lock, service must be stopped")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected renewal arguments")
	}
	changed, err := renew(*root, *ownerLock, time.Now().UTC())
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]bool{"changed": changed})
}
