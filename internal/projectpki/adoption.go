//go:build go1.27

package projectpki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/store"
)

type adoptionInput struct {
	Authority string   `json:"authority"`
	IPs       []string `json:"ips"`
	OldCerts  []string `json:"old_certificates"`
	OldPins   []string `json:"old_sha256"`
}
type adoptionReceipt struct {
	Input adoptionInput `json:"input"`
	CA    string        `json:"ca_sha256"`
	Trust []string      `json:"trust_sha256"`
}

func validFingerprint(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && s == hex.EncodeToString(b)
}
func fileDigest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func inspectJournal(root string, state projectState, quiescent bool) (uint64, error) {
	return store.InspectG4G5Adoption(filepath.Join(root, "private", "project.db"), state.Authority, quiescent)
}

func adoptionPrivate(root string) (string, error) {
	p := filepath.Join(root, "private")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !validProjectName.MatchString(filepath.Base(root)) || trustedDirectory(p) != nil {
		return "", errors.New("invalid canonical project private directory")
	}
	if real, err := filepath.EvalSymlinks(p); err != nil || real != p {
		return "", errors.New("project private directory must be canonical")
	}
	return p, nil
}

func legacyCertificate(private, path, ip, pin string, now time.Time) (string, []byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.HasPrefix(path, private+string(filepath.Separator)) || !validFingerprint(pin) {
		return "", nil, errors.New("old certificate path or fingerprint differs")
	}
	if real, err := filepath.EvalSymlinks(path); err != nil || real != path {
		return "", nil, errors.New("old certificate path must be canonical")
	}
	der, err := readPEM(path, "CERTIFICATE")
	if err != nil {
		return "", nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", nil, err
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || cert.SignatureAlgorithm != x509.ECDSAWithSHA256 || rootFingerprint(cert) != pin || cert.Subject.CommonName == "" || len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(net.ParseIP(ip)) || len(cert.DNSNames) != 0 || len(cert.EmailAddresses) != 0 || len(cert.URIs) != 0 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || !bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return "", nil, errors.New("old listener must match the exact directly trusted G4 certificate")
	}
	raw, err := fssecure.ReadOwnerOnlyFile(path)
	return cert.Subject.CommonName, raw, err
}

func readAdoption(dir string) (adoptionReceipt, projectState, error) {
	var receipt adoptionReceipt
	var state projectState
	if err := trustedDirectory(dir); err != nil {
		return receipt, state, err
	}
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "adoption.json"))
	if err != nil {
		return receipt, state, errors.New("incomplete adoption; retain candidate and reconcile")
	}
	if json.Unmarshal(raw, &receipt) != nil || len(receipt.Input.IPs) != 2 || len(receipt.Input.OldPins) != 2 || len(receipt.Input.OldCerts) != 2 || len(receipt.Trust) != 2 || !validFingerprint(receipt.CA) {
		return receipt, state, errors.New("invalid adoption receipt")
	}
	raw, err = fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return receipt, state, err
	}
	if json.Unmarshal(raw, &state) != nil || !state.validIdentity() || state.TLSVersion != 5 || state.Authority != receipt.Input.Authority || !equalIPs(state.IPs, receipt.Input.IPs) || state.CAFingerprint != receipt.CA {
		return receipt, state, errors.New("adoption state differs")
	}
	return receipt, state, nil
}

func validateAdoption(dir, private string, receipt adoptionReceipt, state projectState, now time.Time, verifyOld bool) error {
	ca, err := parseRoot(filepath.Join(dir, "ca", "root.pem"))
	if err != nil || rootFingerprint(ca) != receipt.CA {
		return errors.New("adoption CA differs")
	}
	if err := checkKey(filepath.Join(dir, "ca", "root.key"), ca); err != nil {
		return err
	}
	profile, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "tls-profile.json"))
	if err != nil || string(profile) != state.profile() {
		return errors.New("adoption TLS profile differs")
	}
	generation, err := currentGeneration(dir)
	if err != nil {
		return err
	}
	for i := range state.IPs {
		if err := checkEndpoint(filepath.Join(generation, fmt.Sprintf("api-%d", i+1)), state.identity(i), ca, now); err != nil {
			return err
		}
		trust, err := fssecure.ReadOwnerOnlyFile(filepath.Join(private, "pki-adoption-trust", fmt.Sprintf("api-%d.pem", i+1)))
		if err != nil || fileDigest(trust) != receipt.Trust[i] {
			return errors.New("published dual trust bundle differs")
		}
		if verifyOld {
			cn, old, err := legacyCertificate(private, receipt.Input.OldCerts[i], state.IPs[i], receipt.Input.OldPins[i], now)
			if err != nil || cn != state.CommonNames[i] {
				return errors.New("legacy trust or identity changed")
			}
			newRoot, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "ca", "root.pem"))
			if err != nil || !bytes.Equal(trust, append(append(old, '\n'), newRoot...)) {
				return errors.New("dual trust material differs from the original pins")
			}
		}
	}
	return nil
}

func prepareAdoption(root string, input adoptionInput, now time.Time) (adoptionReceipt, error) {
	var receipt adoptionReceipt
	private, err := adoptionPrivate(root)
	if err != nil {
		return receipt, err
	}
	if !validFingerprint(input.Authority) || len(input.IPs) != 2 || len(input.OldCerts) != 2 || len(input.OldPins) != 2 || input.IPs[0] != "127.0.0.1" {
		return receipt, errors.New("adoption requires exact authority and two listener certificate pins")
	}
	gateway := net.ParseIP(input.IPs[1])
	if gateway == nil || gateway.To4() == nil || gateway.String() != input.IPs[1] || !gateway.IsPrivate() {
		return receipt, errors.New("invalid project gateway")
	}
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return receipt, err
	}
	defer unlock()
	for _, name := range []string{"pki", "pki.initialized", "pki.restore", "pki.root-fence"} {
		if _, err := os.Lstat(filepath.Join(private, name)); !os.IsNotExist(err) {
			return receipt, errors.New("existing PKI requires recovery or explicit activation replay")
		}
	}
	state := projectState{Project: filepath.Base(root), Mode: "managed", IPs: input.IPs, TLSVersion: 5, Authority: input.Authority}
	version, err := inspectJournal(root, state, false)
	if err != nil {
		return receipt, fmt.Errorf("prepare requires the exact existing G4 journal: %w", err)
	}
	if version != 4 {
		return receipt, errors.New("prepare requires the exact existing G4 journal")
	}
	dir := filepath.Join(private, "pki.adopt")
	if _, err := os.Lstat(dir); err == nil {
		saved, state, err := readAdoption(dir)
		if err != nil {
			return receipt, err
		}
		if saved.Input.Authority != input.Authority || !equalIPs(saved.Input.IPs, input.IPs) || !equalIPs(saved.Input.OldCerts, input.OldCerts) || !equalIPs(saved.Input.OldPins, input.OldPins) {
			return receipt, errors.New("adoption intent differs")
		}
		return saved, validateAdoption(dir, private, saved, state, now, true)
	} else if !os.IsNotExist(err) {
		return receipt, err
	}
	old := make([][]byte, 2)
	for i, ip := range input.IPs {
		cn, pem, err := legacyCertificate(private, input.OldCerts[i], ip, input.OldPins[i], now)
		if err != nil {
			return receipt, err
		}
		state.CommonNames = append(state.CommonNames, cn)
		old[i] = pem
	}
	if !state.validIdentity() {
		return receipt, errors.New("invalid legacy listener identity")
	}
	trustDir := filepath.Join(private, "pki-adoption-trust")
	if _, err := os.Lstat(trustDir); !os.IsNotExist(err) {
		return receipt, errors.New("existing trust candidate requires reconciliation")
	}
	if err := newDirectory(dir); err != nil {
		return receipt, err
	}
	caDir := filepath.Join(dir, "ca")
	if err := createRootWithLifetime(caDir, "Clavirt "+state.Project+" ML-DSA-65 CA", now, managedRootLife); err != nil {
		return receipt, err
	}
	ca, err := parseRoot(filepath.Join(caDir, "root.pem"))
	if err != nil {
		return receipt, err
	}
	state.CAFingerprint = rootFingerprint(ca)
	generation := filepath.Join(dir, "generation-1")
	if err := newDirectory(generation); err != nil {
		return receipt, err
	}
	if err := issueGeneration(generation, state, caDir, ca, now); err != nil {
		return receipt, err
	}
	if err := os.Symlink("generation-1", filepath.Join(dir, "current")); err != nil {
		return receipt, err
	}
	if err := createPrivateFile(filepath.Join(dir, "tls-profile.json"), []byte(state.profile())); err != nil {
		return receipt, err
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return receipt, err
	}
	if err := createPrivateFile(filepath.Join(dir, "state.json"), raw); err != nil {
		return receipt, err
	}
	if err := newDirectory(trustDir); err != nil {
		return receipt, err
	}
	rootPEM, err := fssecure.ReadOwnerOnlyFile(filepath.Join(caDir, "root.pem"))
	if err != nil {
		return receipt, err
	}
	receipt = adoptionReceipt{Input: input, CA: state.CAFingerprint}
	for i, cert := range old {
		bundle := append(append(cert, '\n'), rootPEM...)
		if err := createPrivateFile(filepath.Join(trustDir, fmt.Sprintf("api-%d.pem", i+1)), bundle); err != nil {
			return receipt, err
		}
		receipt.Trust = append(receipt.Trust, fileDigest(bundle))
	}
	if err := validateAdoption(dir, private, receipt, state, now, true); err != nil {
		return receipt, err
	}
	raw, err = json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return receipt, err
	}
	return receipt, createPrivateFile(filepath.Join(dir, "adoption.json"), raw)
}

// Finish is fenced by the same owner lock used by the daemon. Only the daemon
// commits G5 to the journal. An interrupted directory/marker publication can
// resume from the original receipt, and rollback is possible only in G4.
func finishAdoption(root, authority, expectCA string, expectTrust []string, rollback bool, now time.Time) error {
	private, err := adoptionPrivate(root)
	if err != nil {
		return err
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
	staged, active := filepath.Join(private, "pki.adopt"), filepath.Join(private, "pki")
	dir := staged
	if _, err := os.Lstat(active); err == nil {
		if _, err := os.Lstat(staged); !os.IsNotExist(err) {
			return errors.New("conflicting adoption directories")
		}
		dir = active
	} else if !os.IsNotExist(err) {
		return err
	}
	receipt, state, err := readAdoption(dir)
	if err != nil {
		return err
	}
	if state.Project != filepath.Base(root) || state.Authority != authority || receipt.CA != expectCA || !equalIPs(receipt.Trust, expectTrust) {
		return errors.New("adoption approval pins differ")
	}
	version, err := inspectJournal(root, state, true)
	if err != nil {
		return err
	}
	if rollback && version != 4 {
		return errors.New("G5 is committed; rollback to G4 is forbidden")
	}
	if err := validateAdoption(dir, private, receipt, state, now, version == 4); err != nil {
		return err
	}
	marker := filepath.Join(private, "pki.initialized")
	pinned, markerErr := fssecure.ReadOwnerOnlyFile(marker)
	if markerErr == nil && string(pinned) != state.Project+"\n" {
		return errors.New("PKI marker differs")
	}
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return markerErr
	}
	if rollback {
		if dir == active {
			if err := os.Rename(active, staged); err != nil {
				return err
			}
			if err := syncDirectory(private); err != nil {
				return err
			}
		}
		if markerErr == nil {
			if err := os.Remove(marker); err != nil {
				return err
			}
		}
		return syncDirectory(private)
	}
	if dir == staged {
		if version != 4 {
			return errors.New("committed G5 cannot be restored from a staged candidate")
		}
		if err := os.Rename(staged, active); err != nil {
			return err
		}
		if err := syncDirectory(private); err != nil {
			return err
		}
	}
	if markerErr == nil {
		return nil
	}
	return createPrivateFile(marker, []byte(state.Project+"\n"))
}

func RunAdoption(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("pki-adopt", flag.ContinueOnError)
	f.SetOutput(stderr)
	root := f.String("project-root", "", "existing canonical project root")
	authority := f.String("authority", "", "exact existing journal authority")
	phase := f.String("phase", "prepare", "prepare, activate or rollback")
	gateway := f.String("gateway-ip", "", "existing second API IP")
	primaryCert := f.String("old-primary-cert", "", "old directly trusted primary certificate")
	gatewayCert := f.String("old-gateway-cert", "", "old directly trusted gateway certificate")
	primaryPin := f.String("old-primary-sha", "", "SHA256 of original primary DER certificate")
	gatewayPin := f.String("old-gateway-sha", "", "SHA256 of original gateway DER certificate")
	ca := f.String("expect-ca", "", "approved candidate CA SHA256")
	primaryTrust := f.String("expect-primary-trust", "", "accepted dual trust bundle file SHA256")
	gatewayTrust := f.String("expect-gateway-trust", "", "accepted dual trust bundle file SHA256")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected adoption arguments")
	}
	now := time.Now().UTC()
	switch *phase {
	case "prepare":
		if *ca != "" || *primaryTrust != "" || *gatewayTrust != "" {
			return errors.New("prepare does not accept activation pins")
		}
		receipt, err := prepareAdoption(*root, adoptionInput{Authority: *authority, IPs: []string{"127.0.0.1", *gateway}, OldCerts: []string{*primaryCert, *gatewayCert}, OldPins: []string{*primaryPin, *gatewayPin}}, now)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(receipt)
	case "activate", "rollback":
		if *gateway != "" || *primaryCert != "" || *gatewayCert != "" || *primaryPin != "" || *gatewayPin != "" || !validFingerprint(*ca) || !validFingerprint(*primaryTrust) || !validFingerprint(*gatewayTrust) {
			return errors.New("activation or rollback requires only the exact approval pins")
		}
		return finishAdoption(*root, *authority, *ca, []string{*primaryTrust, *gatewayTrust}, *phase == "rollback", now)
	default:
		return errors.New("invalid adoption phase")
	}
}
