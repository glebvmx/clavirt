package httpserver

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

var errProjectTLSProbeIncomplete = errors.New("project TLS preflight did not complete")

// ProjectTLSProfile controls supported portions of Project API TLS.
type ProjectTLSProfile struct {
	Version                        uint64   `json:"version"`
	Mode                           string   `json:"mode"`
	CipherSuites                   []string `json:"cipher_suites"`
	KeyExchangeGroups              []string `json:"key_exchange_groups,omitempty"`
	SuiteHashes                    []string `json:"suite_hashes,omitempty"`
	LocalSignatureSchemes          []string `json:"local_signature_schemes,omitempty"`
	CertificateSignatureAlgorithms []string `json:"certificate_signature_algorithms,omitempty"`
	ApplyGitLabOAuth               bool     `json:"apply_gitlab_oauth,omitempty"`
	Digest                         string   `json:"-"`
	allowed                        map[uint16]bool
}

// CheckProjectTLSServerProfile performs an in-memory handshake using the
// actual listener certificate and a client governed by the same policy.
// It proves one compatible Go client, not compatibility of external clients.
func CheckProjectTLSServerProfile(config *tls.Config, profile *ProjectTLSProfile, host string) (bool, error) {
	if config == nil || profile == nil || len(config.Certificates) != 1 || len(config.Certificates[0].Certificate) == 0 || config.GetCertificate != nil || config.GetConfigForClient != nil {
		return false, fmt.Errorf("project TLS listener cannot be checked")
	}
	leaf, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil {
		return false, fmt.Errorf("project TLS listener certificate invalid")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	client := &tls.Config{ServerName: host, RootCAs: roots, MinVersion: config.MinVersion, MaxVersion: config.MaxVersion}
	result, err := checkProjectTLSHandshake(config, client, profile)
	return result.violation, err
}

type projectTLSHandshake struct {
	violation bool
	version   uint16
	suite     uint16
}

func checkProjectTLSHandshake(config, clientConfig *tls.Config, profile *ProjectTLSProfile) (projectTLSHandshake, error) {
	server := config.Clone()
	client := clientConfig.Clone()
	var violation atomic.Bool
	var version, suite atomic.Uint32
	previous := client.VerifyConnection
	client.VerifyConnection = func(state tls.ConnectionState) error {
		version.Store(uint32(state.Version))
		suite.Store(uint32(state.CipherSuite))
		if previous != nil {
			return previous(state)
		}
		return nil
	}
	audit := func(uint64, uint16) error { violation.Store(true); return nil }
	certificateAudit := func(uint64, string) error { violation.Store(true); return nil }
	if err := ApplyProjectTLSProfile(server, profile, audit, certificateAudit); err != nil {
		return projectTLSHandshake{}, err
	}
	if err := ApplyProjectTLSProfile(client, profile, audit, certificateAudit); err != nil {
		return projectTLSHandshake{}, err
	}
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = serverConn.SetDeadline(deadline)
	_ = clientConn.SetDeadline(deadline)
	result := make(chan error, 1)
	go func() { result <- tls.Server(serverConn, server).Handshake() }()
	clientErr := tls.Client(clientConn, client).Handshake()
	if clientErr != nil {
		_ = clientConn.Close()
	}
	serverErr := <-result
	if serverErr != nil || clientErr != nil {
		var netErr net.Error
		if errors.As(clientErr, &netErr) && netErr.Timeout() || errors.As(serverErr, &netErr) && netErr.Timeout() {
			return projectTLSHandshake{}, errProjectTLSProbeIncomplete
		}
		return projectTLSHandshake{violation: violation.Load()}, fmt.Errorf("project TLS profile incompatible with listener certificate or Go client")
	}
	return projectTLSHandshake{violation: violation.Load(), version: uint16(version.Load()), suite: uint16(suite.Load())}, nil
}

// LoadProjectTLSProfile reads an optional owner-only profile. Its digest uses
// the validated, sorted representation, so formatting does not change it.
func LoadProjectTLSProfile(path string) (*ProjectTLSProfile, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := fssecure.ReadOwnerOnlyFile(path)
	if err != nil {
		return nil, fmt.Errorf("project TLS profile unavailable: %w", err)
	}
	if len(raw) > 65536 {
		return nil, fmt.Errorf("project TLS profile too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, fmt.Errorf("invalid project TLS profile")
	}
	p := &ProjectTLSProfile{}
	seen := make(map[string]bool)
	for dec.More() {
		token, err = dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid project TLS profile")
		}
		name, ok := token.(string)
		if !ok || seen[name] {
			return nil, fmt.Errorf("duplicate or invalid project TLS profile field")
		}
		seen[name] = true
		switch name {
		case "version":
			err = dec.Decode(&p.Version)
		case "mode":
			err = dec.Decode(&p.Mode)
		case "cipher_suites":
			err = dec.Decode(&p.CipherSuites)
		case "key_exchange_groups":
			err = dec.Decode(&p.KeyExchangeGroups)
		case "suite_hashes":
			err = dec.Decode(&p.SuiteHashes)
		case "local_signature_schemes":
			err = dec.Decode(&p.LocalSignatureSchemes)
		case "certificate_signature_algorithms":
			err = dec.Decode(&p.CertificateSignatureAlgorithms)
		case "apply_gitlab_oauth":
			var value json.RawMessage
			err = dec.Decode(&value)
			if err == nil && string(value) != "true" && string(value) != "false" {
				return nil, fmt.Errorf("invalid project TLS profile field %q", name)
			}
			p.ApplyGitLabOAuth = string(value) == "true"
		default:
			return nil, fmt.Errorf("unsupported project TLS profile field %q", name)
		}
		if err != nil {
			return nil, fmt.Errorf("invalid project TLS profile field %q", name)
		}
	}
	if token, err = dec.Token(); err != nil || token != json.Delim('}') {
		return nil, fmt.Errorf("invalid project TLS profile")
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing project TLS profile data")
	}
	if p.Version == 0 || (p.Mode != "audit" && p.Mode != "enforce") || len(p.CipherSuites) == 0 {
		return nil, fmt.Errorf("project TLS profile requires version, mode and cipher suites")
	}
	for _, field := range []struct {
		name   string
		values []string
	}{{"key_exchange_groups", p.KeyExchangeGroups}, {"suite_hashes", p.SuiteHashes}, {"local_signature_schemes", p.LocalSignatureSchemes}, {"certificate_signature_algorithms", p.CertificateSignatureAlgorithms}} {
		if seen[field.name] && len(field.values) == 0 {
			return nil, fmt.Errorf("project TLS profile field %q cannot be empty", field.name)
		}
	}
	supported := make(map[string]uint16)
	for _, suite := range tls.CipherSuites() {
		supported[suite.Name] = suite.ID
	}
	p.allowed = make(map[uint16]bool)
	for _, name := range p.CipherSuites {
		id, ok := supported[name]
		if !ok || p.allowed[id] {
			return nil, fmt.Errorf("unsupported or duplicate project TLS cipher suite %q", name)
		}
		p.allowed[id] = true
	}
	if err := validateProjectTLSAlgorithms(p); err != nil {
		return nil, err
	}
	if err := validateProjectCertificateSignatures(p.CertificateSignatureAlgorithms); err != nil {
		return nil, err
	}
	sort.Strings(p.CipherSuites)
	sort.Strings(p.KeyExchangeGroups)
	sort.Strings(p.SuiteHashes)
	sort.Strings(p.LocalSignatureSchemes)
	sort.Strings(p.CertificateSignatureAlgorithms)
	canonical, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonical)
	p.Digest = hex.EncodeToString(sum[:])
	return p, nil
}

// ApplyProjectTLSProfile retains normal certificate verification and any
// pre-existing VerifyConnection callback. A failed audit fails the handshake.
func ApplyProjectTLSProfile(config *tls.Config, profile *ProjectTLSProfile, audit func(uint64, uint16) error, certificateAudits ...func(uint64, string) error) error {
	if profile == nil {
		return nil
	}
	if config == nil || config.InsecureSkipVerify || audit == nil || len(profile.allowed) == 0 {
		return fmt.Errorf("project TLS profile cannot be enforced")
	}
	if config.GetConfigForClient != nil {
		return fmt.Errorf("dynamic TLS configuration cannot enforce the project profile")
	}
	if len(certificateAudits) > 1 {
		return fmt.Errorf("multiple project TLS certificate audit callbacks")
	}
	var certificateAudit func(uint64, string) error
	var localCertificateViolations []string
	if profile.CertificateSignatureAlgorithms != nil {
		if err := validateProjectCertificateSignatures(profile.CertificateSignatureAlgorithms); err != nil {
			return err
		}
		if len(certificateAudits) != 1 || certificateAudits[0] == nil {
			return fmt.Errorf("project TLS certificate audit unavailable")
		}
		certificateAudit = certificateAudits[0]
		var err error
		localCertificateViolations, err = projectLocalCertificateViolations(config, profile.CertificateSignatureAlgorithms)
		if err != nil {
			return err
		}
		if len(localCertificateViolations) > 0 && profile.Mode == "enforce" {
			return fmt.Errorf("local TLS certificate signature algorithm %s is forbidden", localCertificateViolations[0])
		}
	}
	if profile.Mode == "enforce" {
		minVersion, maxVersion := config.MinVersion, config.MaxVersion
		if minVersion < tls.VersionTLS12 {
			minVersion = tls.VersionTLS12
		}
		if maxVersion == 0 || maxVersion > tls.VersionTLS13 {
			maxVersion = tls.VersionTLS13
		}
		configured := make(map[uint16]bool, len(config.CipherSuites))
		for _, id := range config.CipherSuites {
			configured[id] = true
		}
		var tls12 []uint16
		var tls13 bool
		for _, suite := range tls.CipherSuites() {
			if !projectTLSAllowedSuite(profile, suite.ID) {
				continue
			}
			for _, version := range suite.SupportedVersions {
				switch version {
				case tls.VersionTLS12:
					// Go 1.22 disables RSA key exchange by default. Do not
					// re-enable it when replacing an unspecified suite list.
					if configured[suite.ID] || config.CipherSuites == nil && !strings.HasPrefix(suite.Name, "TLS_RSA_") {
						tls12 = append(tls12, suite.ID)
					}
				case tls.VersionTLS13:
					tls13 = true
				}
			}
		}
		if len(tls12) == 0 && minVersion <= tls.VersionTLS12 {
			minVersion = tls.VersionTLS13
		}
		if !tls13 && maxVersion >= tls.VersionTLS13 {
			maxVersion = tls.VersionTLS12
		}
		if minVersion > maxVersion {
			return fmt.Errorf("project TLS profile has no supported protocol and cipher suite")
		}
		config.MinVersion, config.MaxVersion = minVersion, maxVersion
		if minVersion <= tls.VersionTLS12 {
			config.CipherSuites = tls12
		}
	}
	if err := applyProjectTLSAlgorithms(config, profile); err != nil {
		return err
	}
	if profile.CertificateSignatureAlgorithms != nil {
		// A resumed session can reuse a previously verified chain. Require a
		// fresh certificate verification for every profiled connection.
		config.SessionTicketsDisabled = true
		config.ClientSessionCache = nil
	}
	previous := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if previous != nil {
			if err := previous(state); err != nil {
				return err
			}
		}
		if profile.CertificateSignatureAlgorithms != nil {
			for _, algorithm := range localCertificateViolations {
				if err := certificateAudit(profile.Version, algorithm); err != nil {
					return fmt.Errorf("project TLS certificate policy audit failed: %w", err)
				}
			}
			algorithm, err := projectVerifiedCertificateViolation(state, profile.CertificateSignatureAlgorithms)
			if err != nil {
				return err
			}
			if algorithm != "" {
				if err := certificateAudit(profile.Version, algorithm); err != nil {
					return fmt.Errorf("project TLS certificate policy audit failed: %w", err)
				}
				if profile.Mode == "enforce" {
					return fmt.Errorf("TLS peer certificate signature algorithm %s is forbidden", algorithm)
				}
			}
		}
		if projectTLSAllowedSuite(profile, state.CipherSuite) {
			return nil
		}
		if err := audit(profile.Version, state.CipherSuite); err != nil {
			return fmt.Errorf("project TLS policy audit failed: %w", err)
		}
		if profile.Mode == "enforce" {
			return fmt.Errorf("project TLS cipher suite is forbidden")
		}
		return nil
	}
	return nil
}
