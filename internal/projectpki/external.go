//go:build go1.27

package projectpki

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

// importExternal publishes the initial signed external certificates together.
// The public root and locally generated private keys stay pinned.
func importExternal(root string, certPaths []string, now time.Time) error {
	private := filepath.Join(root, "private")
	dir := filepath.Join(private, "pki")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || trustedDirectory(private) != nil || trustedDirectory(dir) != nil {
		return errors.New("expected initialized private project PKI")
	}
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return err
	}
	var state projectState
	if json.Unmarshal(raw, &state) != nil || state.Mode != "external" || state.Project != filepath.Base(root) || len(state.IPs) != len(certPaths) || len(certPaths) == 0 || len(certPaths) > 2 {
		return errors.New("external certificate count or project identity differs")
	}
	marker, err := fssecure.ReadOwnerOnlyFile(filepath.Join(private, "pki.initialized"))
	if err != nil || string(marker) != state.Project+"\n" {
		return errors.New("project PKI marker differs")
	}
	ca, err := parseRoot(filepath.Join(dir, "ca", "root.pem"))
	if err != nil || rootFingerprint(ca) != state.CAFingerprint {
		return errors.New("pinned CA unavailable")
	}
	target := "generation-1"
	if current, err := currentGeneration(dir); err == nil {
		// A renewal import is a deliberate stopped-owner mutation; it
		// never repoints a running service behind its back.
		ownerUnlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "project.db.owner.lock"))
		if err != nil {
			return err
		}
		defer ownerUnlock()
		n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(current), "generation-"))
		if err != nil || n >= 1000000000 {
			return errors.New("invalid generation")
		}
		next := fmt.Sprintf("generation-%d", n+1)
		if _, err := os.Lstat(filepath.Join(dir, next)); err == nil {
			target = next
		} else if !os.IsNotExist(err) {
			return err
		} else {
			target = filepath.Base(current)
		}
	} else if _, err := os.Lstat(filepath.Join(dir, "current")); !os.IsNotExist(err) {
		return errors.New("current generation requires recovery")
	}
	generation := filepath.Join(dir, target)
	if err := trustedDirectory(generation); err != nil {
		return err
	}
	chains := make([][]byte, len(certPaths))
	for i, path := range certPaths {
		leafDir := filepath.Join(generation, fmt.Sprintf("api-%d", i+1))
		if err := trustedDirectory(leafDir); err != nil {
			return err
		}
		chains[i], err = fssecure.ReadOwnerOnlyFile(path)
		if err != nil {
			return err
		}
		key, err := fssecure.ReadOwnerOnlyFile(filepath.Join(leafDir, "leaf.key"))
		if err != nil {
			return err
		}
		if err := checkEndpointPair(chains[i], key, state.identity(i), ca, now); err != nil {
			return err
		}
	}
	// Reconcile an interrupted import against the original bytes, before
	// publishing any generation as current.
	for i, chain := range chains {
		path := filepath.Join(generation, fmt.Sprintf("api-%d", i+1), "leaf.pem")
		if err := createPrivateFile(path, chain); err != nil {
			old, readErr := fssecure.ReadOwnerOnlyFile(path)
			if readErr != nil || !bytes.Equal(old, chain) {
				return errors.New("external import conflicts with existing certificate")
			}
		}
	}
	link := filepath.Join(dir, "current")
	if current, err := os.Readlink(link); err == nil {
		if current == target {
			return nil
		}
		pending := filepath.Join(dir, "current.pending")
		if err := os.Symlink(target, pending); err != nil {
			old, readErr := os.Readlink(pending)
			if readErr != nil || old != target {
				return errors.New("conflicting pending external import")
			}
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
		if err := os.Rename(pending, link); err != nil {
			return err
		}
	} else if os.IsNotExist(err) {
		if err := os.Symlink(target, link); err != nil {
			return err
		}
	} else {
		return err
	}
	return syncDirectory(dir)
}

func RunImport(args []string, stderr io.Writer) error {
	f := flag.NewFlagSet("pki-import", flag.ContinueOnError)
	f.SetOutput(stderr)
	root := f.String("project-root", "", "canonical project root")
	primary := f.String("cert", "", "signed primary certificate and chain")
	gateway := f.String("gateway-cert", "", "signed additional certificate and chain")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *primary == "" {
		return errors.New("external import needs signed certificate files")
	}
	paths := []string{*primary}
	if *gateway != "" {
		paths = append(paths, *gateway)
	}
	return importExternal(*root, paths, time.Now().UTC())
}

// PrepareExternalRenewal creates the next set of CSRs while the current
// certificates remain active. The signer receives only the public CSRs.
func PrepareExternalRenewal(root string, now time.Time) (string, error) {
	private := filepath.Join(root, "private")
	dir := filepath.Join(private, "pki")
	if trustedDirectory(private) != nil || trustedDirectory(dir) != nil {
		return "", errors.New("invalid project PKI directory")
	}
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return "", err
	}
	defer unlock()
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return "", err
	}
	var state projectState
	if json.Unmarshal(raw, &state) != nil || state.Project != filepath.Base(root) || state.Mode != "external" || len(state.IPs) == 0 || len(state.IPs) > 2 {
		return "", errors.New("invalid external PKI state")
	}
	ca, err := parseRoot(filepath.Join(dir, "ca", "root.pem"))
	if err != nil || rootFingerprint(ca) != state.CAFingerprint {
		return "", errors.New("pinned CA unavailable")
	}
	current, err := currentGeneration(dir)
	if err != nil {
		return "", err
	}
	due := false
	for i := range state.IPs {
		raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(current, fmt.Sprintf("api-%d", i+1), "leaf.pem"))
		if err != nil {
			return "", err
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return "", errors.New("invalid external leaf PEM")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", err
		}
		due = due || !leaf.NotAfter.After(now.Add(renewalWindow))
	}
	if !due {
		return "", nil
	}
	n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(current), "generation-"))
	if err != nil || n >= 1000000000 {
		return "", errors.New("invalid generation")
	}
	next := filepath.Join(dir, fmt.Sprintf("generation-%d", n+1))
	if _, err := os.Lstat(next); os.IsNotExist(err) {
		if err := newDirectory(next); err != nil {
			return "", err
		}
		if err := issueGeneration(next, state, filepath.Join(dir, "ca"), ca, now); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	if err := trustedDirectory(next); err != nil {
		return "", err
	}
	for i := range state.IPs {
		path := filepath.Join(next, fmt.Sprintf("api-%d", i+1))
		if _, err := readPEM(filepath.Join(path, "leaf.csr"), "CERTIFICATE REQUEST"); err != nil {
			return "", errors.New("pending external renewal requires recovery")
		}
		if _, err := readPEM(filepath.Join(path, "leaf.key"), "PRIVATE KEY"); err != nil {
			return "", errors.New("pending external renewal key unavailable")
		}
	}
	return next, nil
}
