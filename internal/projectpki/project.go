//go:build go1.27

package projectpki

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

const defaultProfile = `{
  "version": 1,
  "mode": "enforce",
  "cipher_suites": ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"],
  "key_exchange_groups": ["X25519MLKEM768"],
  "local_signature_schemes": ["mldsa65"],
  "certificate_signature_algorithms": ["ML-DSA-65"]
}
`

var validProjectName = regexp.MustCompile("^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

type projectState struct {
	Project       string   `json:"project"`
	Mode          string   `json:"mode"`
	IPs           []string `json:"ips"`
	CAFingerprint string   `json:"ca_sha256"`
	RootEpoch     uint64   `json:"root_epoch,omitempty"`
	TLSVersion    uint64   `json:"tls_version,omitempty"`
	CommonNames   []string `json:"common_names,omitempty"`
	Authority     string   `json:"authority,omitempty"`
}

func (s projectState) profile() string {
	if s.TLSVersion == 5 {
		return strings.Replace(defaultProfile, `"version": 1`, `"version": 5`, 1)
	}
	return defaultProfile
}

func (s projectState) validIdentity() bool {
	if s.RootEpoch != 0 && (s.RootEpoch < 2 || s.Mode != "managed") {
		return false
	}
	if s.TLSVersion == 0 {
		return len(s.CommonNames) == 0 && s.Authority == ""
	}
	if s.TLSVersion != 5 || s.Mode != "managed" || len(s.IPs) != 2 || len(s.CommonNames) != 2 || !validFingerprint(s.Authority) {
		return false
	}
	for _, cn := range s.CommonNames {
		if cn == "" || len(cn) > 128 || strings.ContainsAny(cn, "\r\n\x00") {
			return false
		}
	}
	return true
}

func (s projectState) identity(index int) identity {
	if len(s.CommonNames) == len(s.IPs) {
		return identity{s.CommonNames[index], s.IPs[index]}
	}
	return projectIdentity(s.Project, index, s.IPs[index])
}

func createPrivateFile(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return syncDirectory(filepath.Dir(path))
}

func projectIdentity(project string, index int, ip string) identity {
	return identity{fmt.Sprintf("Clavirt %s API %d", project, index+1), ip}
}

func parseRoot(path string) (*x509.Certificate, error) {
	der, err := readPEM(path, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if _, ok := mldsa65Public(ca.PublicKey); !ok || ca.SignatureAlgorithm.String() != "ML-DSA-65" ||
		!ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		ca.CheckSignatureFrom(ca) != nil || !bytes.Equal(ca.RawIssuer, ca.RawSubject) {
		return nil, errors.New("expected an ML-DSA-65 self-signed CA")
	}
	return ca, nil
}

func rootFingerprint(ca *x509.Certificate) string {
	return fmt.Sprintf("%x", sha256.Sum256(ca.Raw))
}

func checkKey(path string, certificate *x509.Certificate) error {
	raw, err := readPEM(path, "PRIVATE KEY")
	if err != nil {
		return err
	}
	// tls.X509KeyPair checks the public/private match, but the local issuer
	// must also use the same parameter set as its CA.
	if _, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})); err != nil {
		return errors.New("CA key does not match the pinned certificate")
	}
	return nil
}

func checkEndpoint(dir string, id identity, ca *x509.Certificate, now time.Time) error {
	certPEM, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "leaf.pem"))
	if err != nil {
		return err
	}
	keyPEM, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "leaf.key"))
	if err != nil {
		return err
	}
	return checkEndpointPair(certPEM, keyPEM, id, ca, now)
}

func checkEndpointPair(certPEM, keyPEM []byte, id identity, ca *x509.Certificate, now time.Time) error {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	var leaf *x509.Certificate
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if _, ok := mldsa65Public(cert.PublicKey); !ok || cert.SignatureAlgorithm.String() != "ML-DSA-65" {
			return errors.New("certificate chain must use ML-DSA-65 throughout")
		}
		if i == 0 {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
	}
	if leaf == nil || leaf.IsCA || leaf.Subject.CommonName != id.cn || len(leaf.IPAddresses) != 1 ||
		!leaf.IPAddresses[0].Equal(net.ParseIP(id.ip)) || len(leaf.DNSNames) != 0 ||
		len(leaf.URIs) != 0 || len(leaf.EmailAddresses) != 0 || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		return errors.New("certificate identity or server usage differs from the requested endpoint")
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: id.ip, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

// Initialize creates exactly one project CA and one key for each listener.
// An already populated or partially written project is never bootstrapped
// again. The lock and durable state are independent of the TLS files.
func initialize(root, project, mode, externalCA string, ips []string, now time.Time) (projectState, error) {
	want := projectState{Project: project, Mode: mode, IPs: ips}
	if !validProjectName.MatchString(project) || len(project) > 32 || filepath.Base(root) != project || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return want, errors.New("project root must be absolute and match project identity")
	}
	if mode != "managed" && mode != "external" || len(ips) == 0 || len(ips) > 2 {
		return want, errors.New("expected managed or external PKI and one or two listener addresses")
	}
	if mode == "managed" && externalCA != "" {
		return want, errors.New("managed CA does not take an external CA")
	}
	seen := map[string]bool{}
	for _, address := range ips {
		ip := net.ParseIP(address)
		if ip == nil || ip.String() != address || !(ip.IsLoopback() || ip.To4() != nil && ip.IsPrivate()) || seen[address] {
			return want, errors.New("listener must be a distinct canonical private or loopback IP")
		}
		seen[address] = true
	}
	private := filepath.Join(root, "private")
	if err := trustedDirectory(private); err != nil {
		return want, err
	}
	if real, err := filepath.EvalSymlinks(private); err != nil || real != private {
		return want, errors.New("project private directory must be canonical")
	}
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return want, err
	}
	defer unlock()
	dir := filepath.Join(private, "pki")
	marker := filepath.Join(private, "pki.initialized")
	statePath := filepath.Join(dir, "state.json")
	caDir := filepath.Join(dir, "ca")
	profilePath := filepath.Join(dir, "tls-profile.json")
	if _, err := os.Lstat(dir); err == nil {
		if err := trustedDirectory(dir); err != nil {
			return want, err
		}
		markerBytes, err := fssecure.ReadOwnerOnlyFile(marker)
		if err != nil || string(markerBytes) != project+"\n" {
			return want, errors.New("project PKI marker missing or changed; recovery required")
		}
		data, err := fssecure.ReadOwnerOnlyFile(statePath)
		if err != nil {
			return want, errors.New("PKI exists with incomplete state; recovery required")
		}
		var state projectState
		if json.Unmarshal(data, &state) != nil || state.Project != want.Project || state.Mode != want.Mode || !state.validIdentity() || !equalIPs(state.IPs, want.IPs) {
			return want, errors.New("PKI initialization conflicts with existing project state")
		}
		ca, err := parseRoot(filepath.Join(caDir, "root.pem"))
		if err != nil || rootFingerprint(ca) != state.CAFingerprint {
			return want, errors.New("pinned CA missing or changed; recovery required")
		}
		if mode == "managed" {
			if err := checkKey(filepath.Join(caDir, "root.key"), ca); err != nil {
				return want, fmt.Errorf("managed CA key unavailable: %w", err)
			}
		} else if externalCA != "" {
			candidate, err := parseRoot(externalCA)
			if err != nil || rootFingerprint(candidate) != state.CAFingerprint {
				return want, errors.New("external CA differs from the pinned CA")
			}
		}
		profile, err := fssecure.ReadOwnerOnlyFile(profilePath)
		if err != nil || string(profile) != state.profile() {
			return want, errors.New("initial PKI crypto profile missing or changed")
		}
		if mode == "managed" {
			generation, err := currentGeneration(dir)
			if err != nil {
				return want, err
			}
			if err := checkActiveRoot(private, state, filepath.Base(generation)); err != nil {
				return want, err
			}
			for i := range state.IPs {
				if err := checkEndpoint(filepath.Join(generation, fmt.Sprintf("api-%d", i+1)), state.identity(i), ca, now); err != nil {
					return want, fmt.Errorf("active certificate unavailable: %w", err)
				}
			}
		}
		return state, nil
	} else if !os.IsNotExist(err) {
		return want, err
	}
	// A preexisting journal or legacy TLS pair provides evidence of an older
	// installation. Migrating that identity needs a separate explicit flow.
	for _, name := range []string{"pki.initialized", "pki.restore", "pki.root-fence", "project.db", "project.db-wal", "api.pem", "api.key", "ca.pem"} {
		if _, err := os.Lstat(filepath.Join(private, name)); !os.IsNotExist(err) {
			return want, errors.New("existing project or trust material requires migration, not init")
		}
	}
	var ca *x509.Certificate
	if mode == "external" {
		if externalCA == "" {
			return want, errors.New("external PKI requires an owner-provided root certificate")
		}
		ca, err = parseRoot(externalCA)
		if err != nil {
			return want, err
		}
	}
	if err := createPrivateFile(marker, []byte(project+"\n")); err != nil {
		return want, err
	}
	if err := newDirectory(dir); err != nil {
		return want, err
	}
	caCN := "Clavirt " + project + " ML-DSA-65 CA"
	if mode == "managed" {
		if err := createRootWithLifetime(caDir, caCN, now, managedRootLife); err != nil {
			return want, err
		}
		ca, err = parseRoot(filepath.Join(caDir, "root.pem"))
		if err != nil {
			return want, err
		}
	} else {
		if err := newDirectory(caDir); err != nil {
			return want, err
		}
		if err := putPEM(caDir, "root.pem", "CERTIFICATE", ca.Raw); err != nil {
			return want, err
		}
	}
	want.CAFingerprint = rootFingerprint(ca)
	generation := filepath.Join(dir, "generation-1")
	if err := newDirectory(generation); err != nil {
		return want, err
	}
	if err := issueGeneration(generation, want, caDir, ca, now); err != nil {
		return want, err
	}
	if mode == "managed" {
		if err := os.Symlink("generation-1", filepath.Join(dir, "current")); err != nil {
			return want, err
		}
		if err := syncDirectory(dir); err != nil {
			return want, err
		}
	}
	if err := createPrivateFile(profilePath, []byte(want.profile())); err != nil {
		return want, err
	}
	state, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		return want, err
	}
	if err := createPrivateFile(statePath, state); err != nil {
		return want, err
	}
	return want, nil
}

func equalIPs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i, ip := range a {
		if ip != b[i] {
			return false
		}
	}
	return true
}

// RunInit is deliberately local: no API token, Vault, registry or network
// client is required to create project trust.
func RunInit(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("init", flag.ContinueOnError)
	f.SetOutput(stderr)
	root := f.String("project-root", "", "canonical project storage root with an owner-only private directory")
	project := f.String("project", "", "project ID")
	mode := f.String("pki", "managed", "managed or external")
	externalCA := f.String("external-ca", "", "external CA certificate path")
	loopback := f.String("listen-ip", "127.0.0.1", "primary API IP")
	gateway := f.String("gateway-ip", "", "optional additional API IP")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected init arguments")
	}
	ips := []string{*loopback}
	if *gateway != "" {
		ips = append(ips, *gateway)
	}
	state, err := initialize(*root, *project, *mode, *externalCA, ips, time.Now().UTC())
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(state)
}

func issueGeneration(generation string, state projectState, caDir string, ca *x509.Certificate, now time.Time) error {
	for i := range state.IPs {
		leafDir := filepath.Join(generation, fmt.Sprintf("api-%d", i+1))
		id := state.identity(i)
		if err := createCSR(leafDir, id); err != nil {
			return err
		}
		if state.Mode == "managed" {
			signedDir := filepath.Join(generation, fmt.Sprintf("signed-%d", i+1))
			if err := signCSR(signedDir, caDir, filepath.Join(leafDir, "leaf.csr"), ca.Subject.CommonName, id, now); err != nil {
				return err
			}
			p, err := fssecure.ReadOwnerOnlyFile(filepath.Join(signedDir, "leaf.pem"))
			if err != nil {
				return err
			}
			if err := createPrivateFile(filepath.Join(leafDir, "leaf.pem"), p); err != nil {
				return err
			}
			if err := checkEndpoint(leafDir, id, ca, now); err != nil {
				return err
			}
		}
	}
	return nil
}
