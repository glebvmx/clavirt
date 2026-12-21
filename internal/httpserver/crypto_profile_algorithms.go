package httpserver

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
)

func projectTLSCertificateSupports(cert tls.Certificate, scheme tls.SignatureScheme, minVersion uint16) bool {
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return false
	}
	switch key := signer.Public().(type) {
	case *ecdsa.PublicKey:
		if key == nil {
			return false
		}
		switch scheme {
		case tls.ECDSAWithP256AndSHA256:
			return key.Curve == elliptic.P256()
		case tls.ECDSAWithP384AndSHA384:
			return key.Curve == elliptic.P384()
		case tls.ECDSAWithP521AndSHA512:
			return key.Curve == elliptic.P521()
		}
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return false
		}
		switch scheme {
		case tls.PSSWithSHA256:
			return key.Size() >= 66
		case tls.PSSWithSHA384:
			return key.Size() >= 98
		case tls.PSSWithSHA512:
			return key.Size() >= 130
		case tls.PKCS1WithSHA256:
			return minVersion < tls.VersionTLS13 && key.Size() >= 62
		case tls.PKCS1WithSHA384:
			return minVersion < tls.VersionTLS13 && key.Size() >= 78
		case tls.PKCS1WithSHA512:
			return minVersion < tls.VersionTLS13 && key.Size() >= 94
		}
	case ed25519.PublicKey:
		return scheme == tls.Ed25519
	}
	return projectTLSPostQuantumCertificateSupports(signer, scheme, minVersion)
}

var projectTLSGroups = map[string]tls.CurveID{
	"X25519": tls.X25519,
	"P-256":  tls.CurveP256,
	"P-384":  tls.CurveP384,
	"P-521":  tls.CurveP521,
}

var projectTLSSignatures = map[string]tls.SignatureScheme{
	"rsa_pkcs1_sha256":       tls.PKCS1WithSHA256,
	"rsa_pkcs1_sha384":       tls.PKCS1WithSHA384,
	"rsa_pkcs1_sha512":       tls.PKCS1WithSHA512,
	"rsa_pss_rsae_sha256":    tls.PSSWithSHA256,
	"rsa_pss_rsae_sha384":    tls.PSSWithSHA384,
	"rsa_pss_rsae_sha512":    tls.PSSWithSHA512,
	"ecdsa_secp256r1_sha256": tls.ECDSAWithP256AndSHA256,
	"ecdsa_secp384r1_sha384": tls.ECDSAWithP384AndSHA384,
	"ecdsa_secp521r1_sha512": tls.ECDSAWithP521AndSHA512,
	"ed25519":                tls.Ed25519,
}

func projectTLSSuiteHash(name string) string {
	switch {
	case strings.HasSuffix(name, "_SHA256"):
		return "SHA-256"
	case strings.HasSuffix(name, "_SHA384"):
		return "SHA-384"
	case strings.HasSuffix(name, "_SHA"):
		return "SHA-1"
	default:
		return ""
	}
}

func projectTLSAllowedSuite(p *ProjectTLSProfile, suite uint16) bool {
	if p == nil || !p.allowed[suite] {
		return false
	}
	name := tls.CipherSuiteName(suite)
	if (p.KeyExchangeGroups != nil || p.LocalSignatureSchemes != nil) && strings.HasPrefix(name, "TLS_RSA_") {
		return false
	}
	return p.SuiteHashes == nil || slices.Contains(p.SuiteHashes, projectTLSSuiteHash(name))
}

func validateProjectTLSAlgorithms(p *ProjectTLSProfile) error {
	if p == nil {
		return fmt.Errorf("project TLS profile is missing")
	}
	if p.Mode == "audit" && (p.KeyExchangeGroups != nil || p.LocalSignatureSchemes != nil) {
		return fmt.Errorf("audit of TLS key exchange or handshake signatures is unsupported")
	}
	for _, values := range [][]string{p.KeyExchangeGroups, p.SuiteHashes, p.LocalSignatureSchemes} {
		if values != nil && len(values) == 0 {
			return fmt.Errorf("project TLS algorithm list cannot be empty")
		}
		seen := make(map[string]bool, len(values))
		for _, value := range values {
			if seen[value] {
				return fmt.Errorf("duplicate project TLS algorithm %q", value)
			}
			seen[value] = true
		}
	}
	for _, value := range p.KeyExchangeGroups {
		if _, ok := projectTLSGroups[value]; !ok {
			return fmt.Errorf("unsupported project TLS key exchange group %q", value)
		}
	}
	for _, value := range p.SuiteHashes {
		if value != "SHA-1" && value != "SHA-256" && value != "SHA-384" {
			return fmt.Errorf("unsupported project TLS suite hash %q", value)
		}
	}
	for _, value := range p.LocalSignatureSchemes {
		if _, ok := projectTLSSignatures[value]; !ok {
			return fmt.Errorf("unsupported project TLS local signature %q", value)
		}
	}
	return nil
}

// applyProjectTLSAlgorithms only sets controls exposed by crypto/tls. The
// selected group and peer handshake signature are not exposed by Go 1.22.
func applyProjectTLSAlgorithms(config *tls.Config, p *ProjectTLSProfile) error {
	if config == nil || p == nil {
		return fmt.Errorf("project TLS algorithm configuration is unavailable")
	}
	if err := validateProjectTLSAlgorithms(p); err != nil {
		return err
	}
	if p.Mode != "enforce" || p.KeyExchangeGroups == nil && p.LocalSignatureSchemes == nil {
		return nil
	}
	if config.GetConfigForClient != nil {
		return fmt.Errorf("dynamic TLS configuration cannot enforce the project profile")
	}
	if p.LocalSignatureSchemes != nil && (config.GetCertificate != nil || config.GetClientCertificate != nil) {
		return fmt.Errorf("dynamic TLS certificates cannot enforce local signature policy")
	}
	if config.MinVersion == 0 || config.MinVersion <= tls.VersionTLS12 {
		if len(config.CipherSuites) == 0 {
			return fmt.Errorf("explicit TLS 1.2 suites are required for project algorithm enforcement")
		}
		for _, suite := range config.CipherSuites {
			if !projectTLSAllowedSuite(p, suite) {
				return fmt.Errorf("TLS 1.2 suite violates project algorithm policy")
			}
		}
	}
	var groups []tls.CurveID
	if p.KeyExchangeGroups != nil {
		for _, name := range p.KeyExchangeGroups {
			group := projectTLSGroups[name]
			if len(config.CurvePreferences) == 0 || slices.Contains(config.CurvePreferences, group) {
				groups = append(groups, group)
			}
		}
		if len(groups) == 0 {
			return fmt.Errorf("no permitted TLS key exchange group")
		}
	}
	certificates := slices.Clone(config.Certificates)
	maxVersion := config.MaxVersion
	if p.LocalSignatureSchemes != nil {
		for i := range certificates {
			var schemes []tls.SignatureScheme
			tls13Supported := false
			for _, name := range p.LocalSignatureSchemes {
				scheme := projectTLSSignatures[name]
				if projectTLSCertificateSupports(certificates[i], scheme, config.MinVersion) && (certificates[i].SupportedSignatureAlgorithms == nil || slices.Contains(certificates[i].SupportedSignatureAlgorithms, scheme)) {
					schemes = append(schemes, scheme)
					tls13Supported = tls13Supported || projectTLSCertificateSupports(certificates[i], scheme, tls.VersionTLS13)
				}
			}
			if len(schemes) == 0 {
				return fmt.Errorf("no permitted local TLS signature scheme")
			}
			certificates[i].SupportedSignatureAlgorithms = schemes
			// PKCS#1 signatures are usable in TLS 1.2, but never in TLS 1.3.
			// Avoid advertising a version this certificate cannot negotiate.
			if !tls13Supported && (maxVersion == 0 || maxVersion >= tls.VersionTLS13) {
				maxVersion = tls.VersionTLS12
			}
		}
	}
	if p.KeyExchangeGroups != nil {
		config.CurvePreferences = groups
	}
	if p.LocalSignatureSchemes != nil {
		config.Certificates = certificates
		config.MaxVersion = maxVersion
	}
	config.SessionTicketsDisabled = true
	config.ClientSessionCache = nil
	return nil
}
