//go:build go1.27

// Package projectpki implements local ML-DSA-65 project certificate issuance.
package projectpki

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

const rootCN = "Clavirt ML-DSA-65 CA"
const rootLife = 365 * 24 * time.Hour
const leafLife = 90 * 24 * time.Hour

type identity struct{ cn, ip string }

func listenerIdentity(name string) (identity, error) {
	switch name {
	case "loopback":
		return identity{"Clavirt loopback API", "127.0.0.1"}, nil
	default:
		return identity{}, errors.New("unknown listener identity")
	}
}

func serial() (*big.Int, error) {
	// Positive, unpredictable serial, strictly below the RFC 5280 20-octet limit.
	max := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, max)
	if err == nil && n.Sign() == 0 {
		return nil, errors.New("zero serial, reconcile before retry")
	}
	return n, err
}

func trustedDirectory(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("directory must be owner-only, owned by effective UID, not a symlink")
	}
	return nil
}

func newDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("output must be a new absolute clean directory")
	}
	if err := trustedDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return err // never reuse an existing or partially written intent
	}
	return syncDirectory(filepath.Dir(path))
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func putPEM(dir, name, kind string, der []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err = pem.Encode(f, &pem.Block{Type: kind, Bytes: der}); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return syncDirectory(dir)
}

func readPEM(path, kind string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("input must be absolute clean path")
	}
	if err := trustedDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	raw, err := fssecure.ReadOwnerOnlyFile(path)
	if err != nil {
		return nil, err
	}
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != kind || len(rest) != 0 || len(b.Headers) != 0 {
		return nil, errors.New("unexpected PEM format")
	}
	return b.Bytes, nil
}

func root(out string, now time.Time) error {
	return createRoot(out, rootCN, now)
}

func createRoot(out, cn string, now time.Time) error {
	return createRootWithLifetime(out, cn, now, rootLife)
}

func createRootWithLifetime(out, cn string, now time.Time, lifetime time.Duration) error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	n, err := serial()
	if err != nil {
		return err
	}
	template := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err = newDirectory(out); err != nil {
		return err
	}
	if err = putPEM(out, "root.key", "PRIVATE KEY", pk); err != nil {
		return err
	}
	return putPEM(out, "root.pem", "CERTIFICATE", der)
}

func csr(out, listener string) error {
	id, err := listenerIdentity(listener)
	if err != nil {
		return err
	}
	return createCSR(out, id)
}

func createCSR(out string, id identity) error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: id.cn}, IPAddresses: []net.IP{net.ParseIP(id.ip)}}, key)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err = newDirectory(out); err != nil {
		return err
	}
	if err = putPEM(out, "leaf.key", "PRIVATE KEY", pk); err != nil {
		return err
	}
	return putPEM(out, "leaf.csr", "CERTIFICATE REQUEST", der)
}

func mldsa65Public(v any) (*mldsa.PublicKey, bool) {
	p, ok := v.(*mldsa.PublicKey)
	return p, ok && p != nil && p.Parameters() == mldsa.MLDSA65()
}

func sign(out, rootDir, csrPath, listener string, now time.Time) error {
	id, err := listenerIdentity(listener)
	if err != nil {
		return err
	}
	return signCSR(out, rootDir, csrPath, rootCN, id, now)
}

func signCSR(out, rootDir, csrPath, cn string, id identity, now time.Time) error {
	raw, err := readPEM(filepath.Join(rootDir, "root.pem"), "CERTIFICATE")
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(raw)
	if err != nil {
		return err
	}
	if _, ok := mldsa65Public(ca.PublicKey); !ok || ca.Subject.CommonName != cn || !ca.IsCA || !ca.BasicConstraintsValid || !ca.MaxPathLenZero || ca.KeyUsage&x509.KeyUsageCertSign == 0 || ca.SignatureAlgorithm.String() != "ML-DSA-65" || ca.CheckSignatureFrom(ca) != nil {
		return errors.New("wrong root identity or algorithm")
	}
	if now.Before(ca.NotBefore) || now.Add(leafLife).After(ca.NotAfter) {
		return errors.New("root does not cover leaf validity")
	}
	raw, err = readPEM(filepath.Join(rootDir, "root.key"), "PRIVATE KEY")
	if err != nil {
		return err
	}
	pk, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return err
	}
	key, ok := pk.(*mldsa.PrivateKey)
	if !ok {
		return errors.New("wrong root private key type")
	}
	pub, ok := mldsa65Public(key.Public())
	if !ok || !pub.Equal(ca.PublicKey) {
		return errors.New("root key does not match root certificate")
	}
	data, err := readPEM(csrPath, "CERTIFICATE REQUEST")
	if err != nil {
		return err
	}
	req, err := x509.ParseCertificateRequest(data)
	if err != nil {
		return err
	}
	if _, ok := mldsa65Public(req.PublicKey); !ok || req.CheckSignature() != nil || req.Subject.CommonName != id.cn || len(req.Subject.Names) != 1 || len(req.IPAddresses) != 1 || !req.IPAddresses[0].Equal(net.ParseIP(id.ip)) || len(req.DNSNames) != 0 || len(req.EmailAddresses) != 0 || len(req.URIs) != 0 {
		return errors.New("CSR identity, SAN or signature does not match exact listener")
	}
	n, err := serial()
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: id.cn}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(leafLife), BasicConstraintsValid: true, IPAddresses: []net.IP{net.ParseIP(id.ip)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, req.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: id.ip, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return err
	}
	if err = newDirectory(out); err != nil {
		return err
	}
	return putPEM(out, "leaf.pem", "CERTIFICATE", der)
}

func RunOffline(args []string, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("expected root, csr or sign")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(stderr)
	out := f.String("out", "", "new owner-only output directory")
	listener := f.String("listener", "", "loopback or gateway")
	rootDir := f.String("root-dir", "", "owner-only offline root directory")
	csrPath := f.String("csr", "", "owner-only input CSR")
	if err := f.Parse(args[1:]); err != nil || f.NArg() != 0 {
		return errors.New("invalid flags")
	}
	switch args[0] {
	case "root":
		if *listener != "" || *rootDir != "" || *csrPath != "" {
			return errors.New("root accepts only out")
		}
		return root(*out, time.Now().UTC())
	case "csr":
		if *rootDir != "" || *csrPath != "" {
			return errors.New("csr accepts only out and listener")
		}
		return csr(*out, *listener)
	case "sign":
		return sign(*out, *rootDir, *csrPath, *listener, time.Now().UTC())
	default:
		return errors.New("unknown command")
	}
}
