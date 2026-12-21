//go:build go1.27

package projectpki

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

const recoveryFormat = "clavirt-project-pki-1"

type recoveryPayload struct {
	Format     string            `json:"format"`
	State      projectState      `json:"state"`
	Generation string            `json:"generation"`
	Files      map[string][]byte `json:"files"`
	RootFence  *rootFence        `json:"root_fence,omitempty"`
}

func recoveryFiles(state projectState, generation string) ([]string, error) {
	if !state.validIdentity() || !generationName.MatchString(generation) || len(state.IPs) < 1 || len(state.IPs) > 2 {
		return nil, errors.New("invalid recovery generation or endpoint count")
	}
	files := []string{"state.json", "tls-profile.json", "ca/root.pem"}
	if state.Mode == "managed" {
		files = append(files, "ca/root.key")
	} else if state.Mode != "external" {
		return nil, errors.New("invalid recovery mode")
	}
	for i := range state.IPs {
		for _, name := range []string{"leaf.key", "leaf.pem", "leaf.csr"} {
			files = append(files, filepath.Join(generation, fmt.Sprintf("api-%d", i+1), name))
		}
	}
	return files, nil
}

func recoveryCipher(root, keyPath, archive string) (cipher.AEAD, error) {
	for _, path := range []string{keyPath, archive} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == root || strings.HasPrefix(path, root+string(filepath.Separator)) || trustedDirectory(filepath.Dir(path)) != nil {
			return nil, errors.New("recovery key and archive require separate owner-only canonical paths outside the project")
		}
	}
	for _, path := range []string{keyPath, archive} {
		if real, err := filepath.EvalSymlinks(filepath.Dir(path)); err != nil || real != filepath.Dir(path) {
			return nil, errors.New("recovery directory must be canonical")
		}
	}
	if keyPath == archive {
		return nil, errors.New("recovery key and archive must be distinct")
	}
	raw, err := fssecure.ReadOwnerOnlyFile(keyPath)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, errors.New("recovery key must contain exactly 32 random bytes")
	}
	defer clear(raw)
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func backupPKI(root, keyPath, archive string) error {
	aead, err := recoveryCipher(root, keyPath, archive)
	if err != nil {
		return err
	}
	private := filepath.Join(root, "private")
	dir := filepath.Join(private, "pki")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || trustedDirectory(private) != nil || trustedDirectory(dir) != nil {
		return errors.New("invalid project PKI path")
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
	if json.Unmarshal(raw, &state) != nil || state.Project != filepath.Base(root) {
		return errors.New("invalid project PKI state")
	}
	generation, err := currentGeneration(dir)
	if err != nil {
		return err
	}
	payload := recoveryPayload{Format: recoveryFormat, State: state, Generation: filepath.Base(generation), Files: map[string][]byte{}}
	fence, err := readRootFence(private)
	if err != nil {
		return err
	}
	if err := checkRootFence(fence, state, payload.Generation); err != nil {
		return err
	}
	if fence.Epoch != 0 {
		payload.RootFence = &fence
	}
	names, err := recoveryFiles(state, payload.Generation)
	if err != nil {
		return err
	}
	for _, name := range names {
		payload.Files[name], err = fssecure.ReadOwnerOnlyFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
	}
	if err := validateRecoveredPKI(dir, payload); err != nil {
		return err
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	defer clear(plain)
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ciphertext := aead.Seal(nonce, nonce, plain, []byte(recoveryFormat))
	return createPrivateFile(archive, ciphertext)
}

func validateRecoveredPKI(dir string, payload recoveryPayload) error {
	ca, err := parseRoot(filepath.Join(dir, "ca", "root.pem"))
	if err != nil || rootFingerprint(ca) != payload.State.CAFingerprint {
		return errors.New("recovery CA does not match the pinned fingerprint")
	}
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "tls-profile.json"))
	if err != nil || string(raw) != payload.State.profile() {
		return errors.New("recovery TLS policy differs")
	}
	if payload.State.Mode == "managed" {
		if err := checkKey(filepath.Join(dir, "ca", "root.key"), ca); err != nil {
			return err
		}
	}
	for i := range payload.State.IPs {
		leafDir := filepath.Join(dir, payload.Generation, fmt.Sprintf("api-%d", i+1))
		raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(leafDir, "leaf.pem"))
		if err != nil {
			return err
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return errors.New("invalid leaf PEM")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		// A backup may outlive its leaves. Verify the old chain at its
		// issuance time; startup still requires currently valid leaves.
		if err := checkEndpoint(leafDir, payload.State.identity(i), ca, leaf.NotBefore.Add(time.Second)); err != nil {
			return err
		}
	}
	return nil
}

func restorePKI(root, keyPath, archive, fingerprint, generation string) error {
	aead, err := recoveryCipher(root, keyPath, archive)
	if err != nil {
		return err
	}
	raw, err := fssecure.ReadOwnerOnlyFile(archive)
	if err != nil {
		return err
	}
	if len(raw) < aead.NonceSize()+aead.Overhead() {
		return errors.New("invalid encrypted PKI archive")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(recoveryFormat))
	if err != nil {
		return errors.New("PKI recovery authentication failed")
	}
	defer clear(plain)
	var payload recoveryPayload
	if json.Unmarshal(plain, &payload) != nil || payload.Format != recoveryFormat || payload.State.Project != filepath.Base(root) || payload.State.CAFingerprint != fingerprint || payload.Generation != generation || fingerprint == "" {
		return errors.New("archive identity differs from the independently recorded recovery checkpoint")
	}
	var wantFence rootFence
	if payload.RootFence != nil {
		wantFence = *payload.RootFence
		if !wantFence.valid() {
			return errors.New("invalid archived PKI root fence")
		}
	}
	if err := checkRootFence(wantFence, payload.State, payload.Generation); err != nil {
		return err
	}
	names, err := recoveryFiles(payload.State, payload.Generation)
	if err != nil || len(names) != len(payload.Files) {
		return errors.New("invalid recovery archive contents")
	}
	private := filepath.Join(root, "private")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || trustedDirectory(private) != nil {
		return errors.New("invalid project private directory")
	}
	ownerUnlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "project.db.owner.lock"))
	if err != nil {
		return err
	}
	defer ownerUnlock()
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	currentFence, err := readRootFence(private)
	if err != nil {
		return err
	}
	if currentFence.Epoch != 0 && currentFence != wantFence {
		return errors.New("recovery archive differs from current PKI root fence")
	}
	dir := filepath.Join(private, "pki")
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		return errors.New("existing PKI must be reconciled before recovery")
	}
	marker := filepath.Join(private, "pki.initialized")
	if existing, err := fssecure.ReadOwnerOnlyFile(marker); err == nil {
		if string(existing) != payload.State.Project+"\n" {
			return errors.New("existing PKI identity differs")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	staged := filepath.Join(private, "pki.restore")
	if err := newDirectory(staged); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := trustedDirectory(staged); err != nil {
			return err
		}
	}
	// Interrupted recovery can resume only the same authenticated input.
	intent := []byte(fileDigest(raw))
	intentPath := filepath.Join(staged, "archive.sha256")
	if err := createPrivateFile(intentPath, intent); err != nil {
		existing, readErr := fssecure.ReadOwnerOnlyFile(intentPath)
		if !errors.Is(err, os.ErrExist) || readErr != nil || !bytes.Equal(existing, intent) {
			return errors.New("staged recovery archive differs")
		}
	}
	for _, name := range names {
		data, ok := payload.Files[name]
		if !ok || len(data) == 0 {
			return errors.New("missing recovery component")
		}
		path := filepath.Join(staged, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := createPrivateFile(path, data); err != nil {
			existing, readErr := fssecure.ReadOwnerOnlyFile(path)
			if !errors.Is(err, os.ErrExist) || readErr != nil || !bytes.Equal(existing, data) {
				return err
			}
		}
	}
	// State itself is authenticated twice: in the envelope and as the
	// immutable original file. Verify they agree before making it visible.
	var state projectState
	if json.Unmarshal(payload.Files["state.json"], &state) != nil || state.Project != payload.State.Project || state.Mode != payload.State.Mode || state.CAFingerprint != fingerprint || !equalIPs(state.IPs, payload.State.IPs) || state.TLSVersion != payload.State.TLSVersion || state.RootEpoch != payload.State.RootEpoch || state.Authority != payload.State.Authority || !equalIPs(state.CommonNames, payload.State.CommonNames) {
		return errors.New("recovered state differs")
	}
	if err := validateRecoveredPKI(staged, payload); err != nil {
		return err
	}
	if err := os.Symlink(generation, filepath.Join(staged, "current")); err != nil {
		existing, readErr := os.Readlink(filepath.Join(staged, "current"))
		if !errors.Is(err, os.ErrExist) || readErr != nil || existing != generation {
			return err
		}
	}
	if err := syncDirectory(staged); err != nil {
		return err
	}
	if _, err := os.Lstat(marker); os.IsNotExist(err) {
		if err := createPrivateFile(marker, []byte(payload.State.Project+"\n")); err != nil {
			return err
		}
	}
	if wantFence.Epoch != 0 && currentFence != wantFence {
		if err := writeRootFence(private, wantFence); err != nil {
			return err
		}
	}
	if err := os.Rename(staged, dir); err != nil {
		return err
	}
	return syncDirectory(private)
}

func RunRecovery(args []string, restore bool, stderr io.Writer) error {
	f := flag.NewFlagSet("pki-recovery", flag.ContinueOnError)
	f.SetOutput(stderr)
	root := f.String("project-root", "", "canonical project root")
	key := f.String("recovery-key", "", "owner-only 32-byte key from separate custody")
	archive := f.String("archive", "", "owner-only encrypted PKI archive")
	fingerprint := f.String("expect-ca", "", "independently recorded CA fingerprint (restore)")
	generation := f.String("expect-generation", "", "independently recorded generation (restore)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected recovery arguments")
	}
	if restore {
		return restorePKI(*root, *key, *archive, *fingerprint, *generation)
	}
	if *fingerprint != "" || *generation != "" {
		return errors.New("backup does not take recovery pins")
	}
	return backupPKI(*root, *key, *archive)
}
