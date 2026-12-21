//go:build go1.27

package projectpki

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

var generationName = regexp.MustCompile("^generation-[1-9][0-9]*$")

type Runtime struct {
	Profile string
	Certs   []string
	Keys    []string
}

func currentGeneration(dir string) (string, error) {
	link, err := os.Readlink(filepath.Join(dir, "current"))
	if err != nil || !generationName.MatchString(link) {
		return "", errors.New("current PKI generation missing or invalid")
	}
	path := filepath.Join(dir, link)
	if err := trustedDirectory(path); err != nil {
		return "", err
	}
	return path, nil
}

// ResolveProject returns nil only for a legacy installation with no local PKI
// state. Once initialization starts, missing or conflicting state fails closed
// before a TLS listener or journal can be opened.
func ResolveProject(root string, ips []string, now time.Time) (*Runtime, error) {
	private := filepath.Join(root, "private")
	dir := filepath.Join(private, "pki")
	marker := filepath.Join(private, "pki.initialized")
	_, markerErr := os.Lstat(marker)
	_, dirErr := os.Lstat(dir)
	if os.IsNotExist(markerErr) && os.IsNotExist(dirErr) {
		if _, err := os.Lstat(filepath.Join(private, "pki.restore")); !os.IsNotExist(err) {
			return nil, errors.New("unfinished PKI recovery")
		}
		if _, err := os.Lstat(filepath.Join(private, "pki.root-fence")); !os.IsNotExist(err) {
			return nil, errors.New("interrupted PKI root rollover requires recovery")
		}
		return nil, nil
	}
	if markerErr != nil || dirErr != nil || trustedDirectory(private) != nil || trustedDirectory(dir) != nil {
		return nil, errors.New("project PKI requires recovery")
	}
	lock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return nil, err
	}
	defer lock()
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return nil, err
	}
	var state projectState
	if json.Unmarshal(raw, &state) != nil || state.Project != filepath.Base(root) || !state.validIdentity() || !equalIPs(state.IPs, ips) || (state.Mode != "managed" && state.Mode != "external") {
		return nil, errors.New("project PKI identity or listener configuration differs")
	}
	if state.TLSVersion == 5 {
		if _, err := inspectJournal(root, state, false); err != nil {
			return nil, err
		}
	}
	markerBytes, err := fssecure.ReadOwnerOnlyFile(marker)
	if err != nil || string(markerBytes) != state.Project+"\n" {
		return nil, errors.New("project PKI marker differs")
	}
	ca, err := parseRoot(filepath.Join(dir, "ca", "root.pem"))
	if err != nil || rootFingerprint(ca) != state.CAFingerprint {
		return nil, errors.New("pinned CA unavailable")
	}
	profile := filepath.Join(dir, "tls-profile.json")
	raw, err = fssecure.ReadOwnerOnlyFile(profile)
	if err != nil || string(raw) != state.profile() {
		return nil, errors.New("default PQC profile unavailable or altered")
	}
	generation, err := currentGeneration(dir)
	if err != nil {
		return nil, err
	}
	if err := checkActiveRoot(private, state, filepath.Base(generation)); err != nil {
		return nil, err
	}
	r := &Runtime{Profile: profile}
	for i := range ips {
		leafDir := filepath.Join(generation, fmt.Sprintf("api-%d", i+1))
		if err := checkEndpoint(leafDir, state.identity(i), ca, now); err != nil {
			return nil, err
		}
		r.Certs = append(r.Certs, filepath.Join(leafDir, "leaf.pem"))
		r.Keys = append(r.Keys, filepath.Join(leafDir, "leaf.key"))
	}
	return r, nil
}
