//go:build go1.27

package main

import (
	"fmt"
	"net"
	"time"

	"github.com/glebvmx/clavirt/internal/projectpki"
)

func resolveLocalPKI(root, host, extraBind string, cert, key, profile, extraCert, extraKey *string) error {
	ips := []string{host}
	if extraBind != "" {
		ip, _, err := net.SplitHostPort(extraBind)
		if err != nil {
			return err
		}
		ips = append(ips, ip)
	}
	pki, err := projectpki.ResolveProject(root, ips, time.Now().UTC())
	if err != nil || pki == nil {
		return err
	}
	if *cert != "" || *key != "" || *profile != "" || *extraCert != "" || *extraKey != "" {
		return fmt.Errorf("initialized project PKI selects its own certificates and mandatory TLS profile")
	}
	*cert, *key, *profile = pki.Certs[0], pki.Keys[0], pki.Profile
	if len(pki.Certs) == 2 {
		*extraCert, *extraKey = pki.Certs[1], pki.Keys[1]
	}
	return nil
}

// The owner is the single writer; publication happens only after its
// existing mutation admission barrier and background tasks are drained.
func currentLocalPKIStatus(root string) (managed, due, caChange bool, err error) {
	s, err := projectpki.CheckStatus(root, time.Now().UTC())
	if err != nil {
		return false, false, false, err
	}
	return s.Mode == "managed", s.RenewalDue, s.CAChangeRequired, nil
}

func renewOwnedLocalPKI(root string) (bool, error) {
	return projectpki.RenewOwnedProject(root, time.Now().UTC())
}

func prepareLocalExternalRenewal(root string) (string, error) {
	return projectpki.PrepareExternalRenewal(root, time.Now().UTC())
}

func prepareLocalRootRollover(root string) error {
	_, err := projectpki.PrepareRootRollover(root, "", true, time.Now().UTC())
	return err
}
