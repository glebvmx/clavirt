package httpserver

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

// Explicit project TLS permits a specific private IP without a separate relay.
// The legacy resolver remains loopback-only. Neither wildcard nor public binds
// nor ambient staff credentials are admitted by this opt-in transport.
func ResolveScopedAuthTLS(host, mode, tokenFile, profileFile, root, db, certFile, keyFile string) (AuthConfig, *ProjectProfile, *tls.Config, error) {
	if certFile == "" && keyFile == "" {
		a, p, e := ResolveScopedAuth(host, mode, tokenFile, profileFile, root, db)
		return a, p, nil, e
	}
	if profileFile == "" {
		return AuthConfig{}, nil, nil, fmt.Errorf("project TLS requires private/loopback IP, complete safe certificate/key and explicit project auth")
	}
	transport, err := LoadProjectTLS(host, certFile, keyFile)
	if err != nil {
		return AuthConfig{}, nil, nil, err
	}
	a, p, err := ResolveScopedAuth("127.0.0.1", mode, tokenFile, profileFile, root, db)
	if err != nil {
		return a, p, nil, err
	}
	a.BindHost = host
	return a, p, transport, nil
}

// LoadProjectTLS loads a listener certificate pinned to an exact project IP.
// Callers must separately validate project authentication.
func LoadProjectTLS(host, certFile, keyFile string) (*tls.Config, error) {
	deny := func() (*tls.Config, error) {
		return nil, fmt.Errorf("project TLS requires private/loopback IP, complete safe certificate/key and explicit project auth")
	}
	ip := net.ParseIP(host)
	if certFile == "" || keyFile == "" || ip == nil || !(ip.IsLoopback() || ip.To4() != nil && ip.IsPrivate()) {
		return deny()
	}
	cert, err := fssecure.ReadOwnerOnlyFile(certFile)
	if err != nil {
		return deny()
	}
	key, err := fssecure.ReadOwnerOnlyFile(keyFile)
	if err != nil {
		return deny()
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || len(pair.Certificate) == 0 {
		return deny()
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(host) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return deny()
	}
	serverAuth := len(leaf.ExtKeyUsage) == 0
	for _, usage := range leaf.ExtKeyUsage {
		serverAuth = serverAuth || usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny
	}
	if !serverAuth {
		return deny()
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
}
