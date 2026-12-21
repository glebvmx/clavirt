package main

import "path/filepath"

// programName picks display name from argv0. Canonical CLAVIRT daemon is clavirtd;
// any other basename (including kvmd-libvirt) keeps the legacy compatibility name.
func programName(argv0, canonical, legacy string) string {
	if filepath.Base(argv0) == canonical {
		return canonical
	}
	return legacy
}
