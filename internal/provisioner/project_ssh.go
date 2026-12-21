package provisioner

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
)

// Never grant a duplicate unrestricted key alongside an existing restricted key.
func ProjectSSHKeys(keys []string, allowed []string) ([]string, error) {
	out := []string{}
	if len(keys) > 0 && ValidateSSHKeys(keys) != nil {
		return nil, fmt.Errorf("invalid project SSH keys")
	}
	for _, key := range keys {
		parts := strings.Fields(key)
		raw, err := base64.StdEncoding.DecodeString(parts[1])
		digest := sha256.Sum256(raw)
		fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
		if err != nil || !slices.Contains(allowed, fp) {
			return nil, fmt.Errorf("key outside owner profile")
		}
		plain := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(raw)
		if slices.Contains(out, plain) {
			return nil, fmt.Errorf("duplicate key")
		}
		out = append(out, plain)
	}
	slices.Sort(out)
	return out, nil
}

// ProjectSSHSeed preserves individual keys and renders project keys once, with
// the marker used by the guest reconciler. Historical seed intents can include
// retired project keys, so those entries must not return on a new generation.
func ProjectSSHSeed(individual, keys, retired []string, marker string) ([]string, error) {
	if len(individual) > 0 {
		if err := ValidateSSHKeys(individual); err != nil {
			return nil, err
		}
	}
	result := make([]string, 0, len(individual)+len(keys))
	for _, line := range individual {
		fields := strings.Fields(line)
		key := fields[0] + " " + fields[1]
		if !slices.Contains(keys, key) && !slices.Contains(retired, key) {
			result = append(result, line)
		}
	}
	for _, key := range keys {
		result = append(result, key+" "+marker)
	}
	return result, ValidateSSHKeys(result)
}

func SSHChanges(current, keys, retired, seed []string, marker string) (add, remove []string, err error) {
	for _, key := range slices.Concat(keys, retired) {
		managed := key + " " + marker
		wanted := slices.Contains(keys, key)
		blob := strings.TrimPrefix(key, "ssh-ed25519 ")
		for _, line := range current {
			fields := strings.Fields(line)
			switch {
			case line == managed:
				if !wanted {
					remove = append(remove, line)
				}
			case len(fields) < 2 || strings.HasPrefix(fields[0], "#"):
				continue
			case fields[0]+" "+fields[1] == key:
				if !slices.Contains(seed, line) {
					return nil, nil, fmt.Errorf("unmanaged project SSH key")
				}
				if !slices.Contains(remove, line) {
					remove = append(remove, line)
				}
			case slices.Contains(fields, blob):
				return nil, nil, fmt.Errorf("conflicting SSH options")
			}
		}
		if wanted && !slices.Contains(current, managed) {
			add = append(add, managed)
		}
	}
	return add, remove, nil
}
