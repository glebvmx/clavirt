//go:build !go1.27

package httpserver

import (
	"crypto"
	"crypto/tls"
)

func projectTLSPostQuantumCertificateSupports(crypto.Signer, tls.SignatureScheme, uint16) bool {
	return false
}
