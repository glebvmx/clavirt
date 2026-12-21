//go:build libvirt

package main

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/executor"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
	"path/filepath"
	"strings"
)

func parseColdRestoreGrant(raw, archive, work, staging string, deny, configured bool) (string, error) {
	if raw == "" && archive == "" && work == "" && staging == "" {
		return "", nil
	}
	id, err := executor.ParseAllowHostMutateUUID(raw)
	if err != nil || id == "00000000-0000-0000-0000-000000000000" || !deny || !configured {
		return "", fmt.Errorf("restore requires canonical --allow-cold-restore-uuid, --deny-host-mutate and explicit remote or local source configuration")
	}
	roots := []string{archive, work, staging}
	for j, p := range roots {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return "", fmt.Errorf("restore requires canonical --restore-archive-root, --restore-work-dir and --restore-staging-root")
		}
		for _, q := range roots[:j] {
			if p == q || strings.HasPrefix(p, q+"/") || strings.HasPrefix(q, p+"/") {
				return "", fmt.Errorf("restore roots overlap")
			}
		}
	}
	return id, nil
}

func wireLocalColdRestore(ex *executor.Executor, source libvirtbackend.LocalBackupSource, nodeID, observedHost, archive, copiedArchive, work, staging, grant string, worker libvirtbackend.ColdMigrationWorkerConfig) error {
	if nodeID != source.ID || grant == "" {
		return fmt.Errorf("local restore needs exact node and UUID grant")
	}
	observed := executor.ColdMigrateNodeIdentity{ID: nodeID, HostUUID: observedHost}
	artifacts, err := libvirtbackend.NewLocalColdRestoreRuntimeArtifacts(source, observed, archive, copiedArchive, work, staging, worker)
	if err != nil {
		return err
	}
	resolver, err := libvirtbackend.NewLocalColdRestoreResolutionProvider(source, observed, worker)
	if err != nil {
		return err
	}
	ex.ColdRestoreArtifacts, ex.ColdRestoreResolver = artifacts, resolver
	ex.AllowColdRestoreUUID = map[string]struct{}{grant: {}}
	return nil
}
func wireColdRestore(ex *executor.Executor, nodes executor.ColdMigrateNodeConfig, nodeID, observedHost, archive, work, staging, grant string, worker libvirtbackend.ColdMigrationWorkerConfig) error {
	if err := nodes.Validate(); err != nil {
		return err
	}
	if nodeID != nodes.Source.ID || observedHost != nodes.Source.HostUUID {
		return fmt.Errorf("restore archive host differs from observed local node")
	}
	artifacts, err := libvirtbackend.NewColdRestoreRuntimeArtifacts(nodes.Destination, nodes.Source, archive, work, staging, worker)
	if err != nil {
		return err
	}
	resolver, err := libvirtbackend.NewColdRestoreResolutionProvider(nodes.Destination, worker)
	if err != nil {
		return err
	}
	ex.ColdRestoreArtifacts = artifacts
	ex.ColdRestoreResolver = resolver
	ex.AllowColdRestoreUUID = map[string]struct{}{grant: {}}
	return nil
}
