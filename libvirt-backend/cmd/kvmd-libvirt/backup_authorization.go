//go:build libvirt

package main

import (
	"context"
	"fmt"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
	"path/filepath"
)

func parseColdBackupGrant(raw, root string, deny, configured bool) (string, error) {
	if raw == "" && root == "" {
		return "", nil
	}
	id, err := executor.ParseAllowHostMutateUUID(raw)
	if err != nil || id == "00000000-0000-0000-0000-000000000000" || !deny || !configured || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return "", fmt.Errorf("--allow-cold-backup-uuid requires canonical UUID, --deny-host-mutate, configured remote or local source and canonical private --backup-root")
	}
	return id, nil
}

func wireColdBackup(ex *executor.Executor, nodes executor.ColdMigrateNodeConfig, nodeID, observedHost, root, grant string, worker libvirtbackend.ColdMigrationWorkerConfig) error {
	if err := nodes.Validate(); err != nil {
		return err
	}
	if nodeID != nodes.Source.ID || observedHost != nodes.Source.HostUUID {
		return fmt.Errorf("backup archive host differs from pinned local node")
	}
	collector, err := libvirtbackend.NewColdBackupCollector(nodes.Destination, executor.ColdMigrateNodeIdentity{ID: nodeID, HostUUID: observedHost}, root, worker)
	if err != nil {
		return err
	}
	ex.ColdBackupCollector = collector
	ex.ColdBackupAbortVerifier = func(ctx context.Context, b store.BackupBinding) (store.BackupAbortProof, error) {
		return worker.ObserveBackupAbort(ctx, nodes.Destination, b)
	}
	ex.AllowColdBackupUUID = map[string]struct{}{grant: {}}
	return nil
}
