//go:build libvirt

package main

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/executor"
)

func parseColdMigrateGrant(raw string, deny, configured bool) (string, error) {
	if raw == "" {
		return "", nil
	}
	id, err := executor.ParseAllowHostMutateUUID(raw)
	if err != nil {
		return "", fmt.Errorf("--allow-cold-migrate-uuid must be a UUID")
	}
	if !deny || !configured {
		return "", fmt.Errorf("--allow-cold-migrate-uuid requires --deny-host-mutate and --migration-nodes")
	}
	return id, nil
}
