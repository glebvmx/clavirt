//go:build go1.27

package projectpki

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagedProjectInit(t *testing.T) {
	root := filepath.Join(t.TempDir(), "greenfield")
	private := filepath.Join(root, "private")
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ips := []string{"127.0.0.1", "10.1.2.1"}
	first, err := initialize(root, "greenfield", "managed", "", ips, now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := initialize(root, "greenfield", "managed", "", ips, now)
	if err != nil || second.CAFingerprint != first.CAFingerprint {
		t.Fatal("reinitialization changed the CA", err)
	}
	if _, err := initialize(root, "greenfield", "managed", "", []string{"127.0.0.1"}, now); err == nil {
		t.Fatal("listener drift accepted")
	}
	key := filepath.Join(private, "pki", "ca", "root.key")
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := initialize(root, "greenfield", "managed", "", ips, now); err == nil {
		t.Fatal("lost key silently regenerated")
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Fatal("lost key was recreated")
	}
	if _, err := CheckStatus(root, now); err == nil {
		t.Fatal("lost CA key was not detected by status")
	}
}

func TestInitRefusesExistingJournal(t *testing.T) {
	root := filepath.Join(t.TempDir(), "existing")
	private := filepath.Join(root, "private")
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(private, "project.db"), []byte("old journal"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := initialize(root, "existing", "managed", "", []string{"127.0.0.1"}, time.Now()); err == nil {
		t.Fatal("existing project was bootstrapped again")
	}
	if _, err := os.Stat(filepath.Join(private, "pki")); !os.IsNotExist(err) {
		t.Fatal("PKI created on existing project")
	}
}

func TestExternalProjectInitNoSigningKey(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	caDir := filepath.Join(parent, "external-ca")
	if err := createRoot(caDir, "External CA", time.Now()); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "external-project")
	if err := os.MkdirAll(filepath.Join(root, "private"), 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(caDir, "root.pem")
	first, err := initialize(root, "external-project", "external", ca, []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, err := initialize(root, "external-project", "external", "", []string{"127.0.0.1"}, time.Now())
	if err != nil || first.CAFingerprint != second.CAFingerprint {
		t.Fatal("external identity changed", err)
	}
	if _, err := os.Stat(filepath.Join(root, "private", "pki", "ca", "root.key")); !os.IsNotExist(err) {
		t.Fatal("external CA key unexpectedly installed")
	}
	if _, err := os.Stat(filepath.Join(root, "private", "pki", "generation-1", "api-1", "leaf.csr")); err != nil {
		t.Fatal(err)
	}
}

func TestManagedRenewBothEndpoints(t *testing.T) {
	root := filepath.Join(t.TempDir(), "renewal")
	private := filepath.Join(root, "private")
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ips := []string{"127.0.0.1", "10.1.2.1"}
	state, err := initialize(root, "renewal", "managed", "", ips, now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := ResolveProject(root, ips, now)
	if err != nil {
		t.Fatal(err)
	}
	ownerLock := filepath.Join(private, "project.db.owner.lock")
	if changed, err := renew(root, ownerLock, now); changed || err != nil {
		t.Fatal("premature renewal", err)
	}
	changed, err := renew(root, ownerLock, now.Add(61*24*time.Hour))
	if !changed || err != nil {
		t.Fatal("renewal failed", err)
	}
	after, err := ResolveProject(root, ips, now.Add(61*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for i := range ips {
		if after.Certs[i] == before.Certs[i] || after.Keys[i] == before.Keys[i] {
			t.Fatal("endpoint was not rotated")
		}
	}
	repeated, err := initialize(root, "renewal", "managed", "", ips, now.Add(61*24*time.Hour))
	if err != nil || repeated.CAFingerprint != state.CAFingerprint {
		t.Fatal("CA changed on renewal", err)
	}
	if changed, err := renew(root, ownerLock, now.Add(61*24*time.Hour)); changed || err != nil {
		t.Fatal("duplicate renewal", err)
	}
}

func TestRuntimeRefusesLostPKIDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lost")
	private := filepath.Join(root, "private")
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ips := []string{"127.0.0.1"}
	if _, err := initialize(root, "lost", "managed", "", ips, now); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(private, "pki"), filepath.Join(private, "lost-pki")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveProject(root, ips, now); err == nil {
		t.Fatal("lost state accepted")
	}
	if _, err := initialize(root, "lost", "managed", "", ips, now); err == nil {
		t.Fatal("lost CA recreated")
	}
}

func TestExternalImportVerifiesBeforePublication(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	caDir := filepath.Join(parent, "external-ca")
	now := time.Now().UTC()
	if err := createRoot(caDir, "External CA", now); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "external")
	if err := os.MkdirAll(filepath.Join(root, "private"), 0700); err != nil {
		t.Fatal(err)
	}
	ips := []string{"127.0.0.1", "10.1.2.1"}
	if _, err := initialize(root, "external", "external", filepath.Join(caDir, "root.pem"), ips, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveProject(root, ips, now); err == nil {
		t.Fatal("external project starts without signatures")
	}
	generation := filepath.Join(root, "private", "pki", "generation-1")
	paths := []string{}
	for i, ip := range ips {
		leaf := filepath.Join(generation, fmt.Sprintf("api-%d", i+1))
		signed := filepath.Join(parent, fmt.Sprintf("signed-%d", i+1))
		if err := signCSR(signed, caDir, filepath.Join(leaf, "leaf.csr"), "External CA", projectIdentity("external", i, ip), now); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, filepath.Join(signed, "leaf.pem"))
	}
	if err := importExternal(root, []string{paths[1], paths[0]}, now); err == nil {
		t.Fatal("swapped identities accepted")
	}
	if _, err := ResolveProject(root, ips, now); err == nil {
		t.Fatal("failed import was published")
	}
	if err := importExternal(root, paths, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveProject(root, ips, now); err != nil {
		t.Fatal(err)
	}
	if err := importExternal(root, paths, now); err != nil {
		t.Fatal("same import is not idempotent", err)
	}
	later := now.Add(61 * 24 * time.Hour)
	next, err := PrepareExternalRenewal(root, later)
	if err != nil || filepath.Base(next) != "generation-2" {
		t.Fatal("external renewal not prepared", err)
	}
	if repeat, err := PrepareExternalRenewal(root, later); err != nil || repeat != next {
		t.Fatal("external renewal intent changed", err)
	}
	newPaths := []string{}
	for i, ip := range ips {
		signed := filepath.Join(parent, fmt.Sprintf("renewed-%d", i+1))
		if err := signCSR(signed, caDir, filepath.Join(next, fmt.Sprintf("api-%d", i+1), "leaf.csr"), "External CA", projectIdentity("external", i, ip), later); err != nil {
			t.Fatal(err)
		}
		newPaths = append(newPaths, filepath.Join(signed, "leaf.pem"))
	}
	if err := importExternal(root, newPaths, later); err != nil {
		t.Fatal(err)
	}
	r, err := ResolveProject(root, ips, later)
	if err != nil || !strings.Contains(r.Certs[0], "generation-2") {
		t.Fatal("external renewal not activated", err)
	}
}

func TestEncryptedPKIRecovery(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "recovery")
	private := filepath.Join(root, "private")
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ips := []string{"127.0.0.1"}
	state, err := initialize(root, "recovery", "managed", "", ips, now)
	if err != nil {
		t.Fatal(err)
	}
	key, archive := filepath.Join(parent, "key"), filepath.Join(parent, "archive")
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	if err := createPrivateFile(key, keyBytes); err != nil {
		t.Fatal(err)
	}
	if err := backupPKI(root, key, archive); err != nil {
		t.Fatal(err)
	}
	recovered := filepath.Join(parent, "fresh", "recovery")
	if err := os.MkdirAll(filepath.Join(recovered, "private"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := restorePKI(recovered, key, archive, state.CAFingerprint, "generation-2"); err == nil {
		t.Fatal("stale backup accepted")
	}
	wrong := filepath.Join(parent, "wrong")
	if err := createPrivateFile(wrong, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := restorePKI(recovered, wrong, archive, state.CAFingerprint, "generation-1"); err == nil {
		t.Fatal("wrong decryption key accepted")
	}
	if err := restorePKI(recovered, key, archive, state.CAFingerprint, "generation-1"); err != nil {
		t.Fatal(err)
	}
	got, err := initialize(recovered, "recovery", "managed", "", ips, now)
	if err != nil || got.CAFingerprint != state.CAFingerprint {
		t.Fatal("recovery changed CA", err)
	}
	if _, err := ResolveProject(recovered, ips, now); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentInitRetainsOneRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "concurrent")
	if err := os.MkdirAll(filepath.Join(root, "private"), 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ips := []string{"127.0.0.1"}
	type result struct {
		state projectState
		err   error
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			state, err := initialize(root, "concurrent", "managed", "", ips, now)
			results <- result{state, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil && second.err != nil {
		t.Fatal(first.err, second.err)
	}
	active, err := initialize(root, "concurrent", "managed", "", ips, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []result{first, second} {
		if r.err == nil && r.state.CAFingerprint != active.CAFingerprint {
			t.Fatal("concurrent init changed CA")
		}
	}
}
