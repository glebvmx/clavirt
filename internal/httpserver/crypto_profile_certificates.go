package httpserver

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
)

// These names are x509.SignatureAlgorithm.String() values in the pinned Go.
var projectCertificateSignatureNames = []string{
	"MD2-RSA", "MD5-RSA", "SHA1-RSA", "SHA256-RSA", "SHA384-RSA", "SHA512-RSA",
	"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS", "DSA-SHA1", "DSA-SHA256",
	"ECDSA-SHA1", "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "Ed25519",
}

func validateProjectCertificateSignatures(values []string) error {
	if values == nil {
		return nil
	}
	if len(values) == 0 {
		return fmt.Errorf("certificate signature algorithm list cannot be empty")
	}
	seen := make(map[string]bool, len(values))
	for _, name := range values {
		if !slices.Contains(projectCertificateSignatureNames, name) || seen[name] {
			return fmt.Errorf("unsupported or duplicate certificate signature algorithm %q", name)
		}
		seen[name] = true
	}
	return nil
}

func projectCertificateSignatureName(cert *x509.Certificate) string {
	if cert == nil {
		return "unknown"
	}
	name := cert.SignatureAlgorithm.String()
	if !slices.Contains(projectCertificateSignatureNames, name) {
		return "unknown"
	}
	return name
}

// Local chains are presentation material, not verified paths. The leaf is
// always checked, including a directly trusted self-signed listener leaf.
func projectLocalCertificateViolations(config *tls.Config, allowed []string) ([]string, error) {
	if config.GetCertificate != nil || config.GetClientCertificate != nil || config.GetConfigForClient != nil {
		return nil, fmt.Errorf("dynamic TLS certificate selection cannot enforce the certificate profile")
	}
	var violations []string
	for _, pair := range config.Certificates {
		if len(pair.Certificate) == 0 {
			return nil, fmt.Errorf("empty local TLS certificate chain")
		}
		for i, der := range pair.Certificate {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("invalid local TLS certificate")
			}
			// The final presented self-signed root is trust material. Do not
			// treat its signature as a verified link in the path.
			if i > 0 && i == len(pair.Certificate)-1 && bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil {
				continue
			}
			name := projectCertificateSignatureName(cert)
			if !slices.Contains(allowed, name) && !slices.Contains(violations, name) {
				violations = append(violations, name)
			}
		}
	}
	return violations, nil
}

// A verified path is acceptable when all its non-root signatures are allowed.
// Root self-signatures are outside the verified chain. A directly trusted leaf
// is therefore accepted as an anchor, independently of its self-signature.
func projectVerifiedCertificateViolation(state tls.ConnectionState, allowed []string) (string, error) {
	if len(state.PeerCertificates) == 0 && len(state.VerifiedChains) == 0 {
		return "", nil // A server need not request a client certificate.
	}
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil || len(state.VerifiedChains) == 0 {
		return "", fmt.Errorf("TLS peer certificate chain was not verified")
	}
	var firstViolation string
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || chain[0] == nil || chain[len(chain)-1] == nil || !bytes.Equal(chain[0].Raw, state.PeerCertificates[0].Raw) {
			return "", fmt.Errorf("invalid TLS verified certificate chain")
		}
		var violation string
		for _, cert := range chain[:len(chain)-1] {
			name := projectCertificateSignatureName(cert)
			if !slices.Contains(allowed, name) {
				violation = name
				break
			}
		}
		if violation == "" {
			return "", nil
		}
		if firstViolation == "" {
			firstViolation = violation
		}
	}
	return firstViolation, nil
}
