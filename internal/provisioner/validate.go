package provisioner

import (
	"net"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Safe path segment / identity: no dots-only, no separators, no traversal.
var reSafeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
var reHex64 = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
var reMAC = regexp.MustCompile(`(?i)^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
var reUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func denyUsage(msg string, details map[string]any) error {
	return &policy.Error{Code: domain.CodeUsage, Message: msg, Details: details}
}

func denyForeign(msg string, details map[string]any) error {
	return &policy.Error{Code: domain.CodeForeign, Message: msg, Details: details}
}

func denyOwnership(msg string, details map[string]any) error {
	return &policy.Error{Code: domain.CodeOwnership, Message: msg, Details: details}
}

func validateSafeID(field, v string) error {
	if v == "" || !reSafeID.MatchString(v) || strings.Contains(v, "..") {
		return denyUsage("invalid "+field, map[string]any{field: v})
	}
	return nil
}

func validateMAC(mac string) error {
	if !reMAC.MatchString(mac) {
		return denyUsage("invalid mac", map[string]any{"mac": mac})
	}
	return nil
}

func validateIP(ip string) error {
	if net.ParseIP(ip) == nil {
		return denyUsage("invalid ip", map[string]any{"ip": ip})
	}
	return nil
}

func validateUUID(u string) error {
	if !reUUID.MatchString(u) {
		return denyUsage("invalid uuid", map[string]any{"uuid": u})
	}
	return nil
}

func normalizeDigest(imageDigest string) (string, error) {
	digest := strings.TrimSpace(imageDigest)
	if mapped, ok := knownBaseDigests[digest]; ok {
		digest = mapped
	}
	if strings.HasPrefix(digest, "sha256:") {
		digest = strings.TrimPrefix(digest, "sha256:")
	}
	if !reHex64.MatchString(digest) {
		return "", denyUsage("invalid image_digest", map[string]any{"image_digest": imageDigest})
	}
	return strings.ToLower(digest), nil
}
