//go:build go1.27

package projectpki

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

type Status struct {
	RootEpoch        uint64      `json:"root_epoch"`
	Mode             string      `json:"mode"`
	CAFingerprint    string      `json:"ca_sha256"`
	CAExpires        time.Time   `json:"ca_expires"`
	CAChangeRequired bool        `json:"ca_change_required"`
	Generation       string      `json:"generation"`
	LeafExpires      []time.Time `json:"leaf_expires"`
	RenewalDue       bool        `json:"renewal_due"`
}

func CheckStatus(root string, now time.Time) (Status, error) {
	var result Status
	private := filepath.Join(root, "private")
	dir := filepath.Join(private, "pki")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || trustedDirectory(private) != nil || trustedDirectory(dir) != nil {
		return result, errors.New("invalid project PKI directory")
	}
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return result, err
	}
	defer unlock()
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return result, err
	}
	var state projectState
	if json.Unmarshal(raw, &state) != nil || state.Project != filepath.Base(root) || !state.validIdentity() || (state.Mode != "managed" && state.Mode != "external") || len(state.IPs) == 0 || len(state.IPs) > 2 {
		return result, errors.New("invalid project PKI state")
	}
	ca, err := parseRoot(filepath.Join(dir, "ca", "root.pem"))
	if err != nil || rootFingerprint(ca) != state.CAFingerprint {
		return result, errors.New("pinned CA unavailable")
	}
	if state.Mode == "managed" {
		if err := checkKey(filepath.Join(dir, "ca", "root.key"), ca); err != nil {
			return result, fmt.Errorf("managed CA key unavailable: %w", err)
		}
	}
	result = Status{Mode: state.Mode, CAFingerprint: state.CAFingerprint, CAExpires: ca.NotAfter, CAChangeRequired: !ca.NotAfter.After(now.Add(leafLife + renewalWindow))}
	current, err := currentGeneration(dir)
	if err != nil {
		return result, err
	}
	result.Generation = filepath.Base(current)
	if err := checkActiveRoot(private, state, result.Generation); err != nil {
		return result, err
	}
	result.RootEpoch = max(uint64(1), state.RootEpoch)
	for i := range state.IPs {
		path := filepath.Join(current, fmt.Sprintf("api-%d", i+1))
		raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(path, "leaf.pem"))
		if err != nil {
			return result, err
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return result, errors.New("invalid leaf PEM")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return result, err
		}
		if err := checkEndpoint(path, state.identity(i), ca, leaf.NotBefore.Add(time.Second)); err != nil {
			return result, err
		}
		result.LeafExpires = append(result.LeafExpires, leaf.NotAfter)
		result.RenewalDue = result.RenewalDue || !leaf.NotAfter.After(now.Add(renewalWindow))
	}
	return result, nil
}

func RunStatus(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("pki-status", flag.ContinueOnError)
	f.SetOutput(stderr)
	root := f.String("project-root", "", "canonical project root")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected status arguments")
	}
	s, err := CheckStatus(*root, time.Now().UTC())
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(s)
}
