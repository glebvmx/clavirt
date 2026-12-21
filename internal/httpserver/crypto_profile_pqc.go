//go:build go1.27

package httpserver

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
)

func init() {
	projectTLSGroups["X25519MLKEM768"] = tls.X25519MLKEM768
	projectTLSSignatures["mldsa65"] = tls.MLDSA65
	projectCertificateSignatureNames = append(projectCertificateSignatureNames, "ML-DSA-65")
}

func projectTLSPostQuantumCertificateSupports(signer crypto.Signer, scheme tls.SignatureScheme, minVersion uint16) bool {
	key, ok := signer.Public().(*mldsa.PublicKey)
	return ok && key != nil && key.Parameters() == mldsa.MLDSA65() && scheme == tls.MLDSA65 && minVersion >= tls.VersionTLS13
}
