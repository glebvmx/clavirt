package provisioner

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode"
)

func ImageDigest(input string) (string, error) {
	digest, err := normalizeDigest(input)
	if err != nil {
		return "", err
	}
	return "sha256:" + digest, nil
}

// ValidateSSHKeys accepts only explicit, bounded Ed25519 public keys. Keys/options
// and seed contents never enter error details. No implicit operator access key.
func ValidateSSHKeys(keys []string) error {
	if len(keys) < 1 || len(keys) > 16 {
		return denyUsage("ssh_authorized_keys requires 1..16 Ed25519 keys", nil)
	}
	prefix := append([]byte{0, 0, 0, 11}, append([]byte("ssh-ed25519"), 0, 0, 0, 32)...)
	for _, key := range keys {
		if len(key) > 512 || strings.IndexFunc(key, unicode.IsControl) >= 0 {
			return denyUsage("invalid ssh_authorized_keys", nil)
		}
		f := strings.Fields(key)
		if len(f) < 2 || f[0] != "ssh-ed25519" {
			return denyUsage("invalid ssh_authorized_keys", nil)
		}
		wire, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil || len(wire) != 51 || !bytes.Equal(wire[:19], prefix) {
			return denyUsage("invalid ssh_authorized_keys", nil)
		}
	}
	return nil
}

func seedInstanceID(spec Spec) string {
	// Fixed length, unambiguous fields, stable within one immutable generation.
	h := sha256.Sum256([]byte(spec.Name + "\x00" + spec.GenerationID + "\x00" + spec.ConfigHash))
	return fmt.Sprintf("clavirt-%x", h[:24])
}

// AdmitReplaceSeed is read-only admission before executor Stop or generation writes.
func (p *LibvirtDisposable) AdmitReplaceSeed(spec Spec) error {
	if err := p.validateSpec(spec, true); err != nil {
		return err
	}
	diskGB := spec.DiskGB
	if diskGB <= 0 {
		diskGB = 10
	}
	return p.AssertOverlaySize(spec.ImageDigest, diskGB)
}

// SeedHostKey extracts only the unambiguous public key for this generation.
// Neither serial text nor key comments cross the owner API boundary.
func SeedHostKey(spec Spec, tail []byte) (string, bool) {
	prefix := seedInstanceID(spec) + " "
	key := ""
	for _, line := range strings.Split(string(tail), "\n") {
		candidate, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), prefix)
		if !ok {
			continue
		}
		if len(candidate) != len("ssh-ed25519 ")+68 || !strings.HasPrefix(candidate, "ssh-ed25519 ") ||
			ValidateSSHKeys([]string{candidate}) != nil || key != "" && key != candidate {
			return "", false
		}
		key = candidate
	}
	return key, key != ""
}
