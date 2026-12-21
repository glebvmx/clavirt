//go:build libvirt

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/host"
	"io"
	"os"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

func loadImportedBackupSource(path, nodeID, grant, root string, deny, local bool) (*libvirtbackend.ImportedBackupSource, error) {
	if path == "" {
		return nil, nil
	}
	if !deny || !local || grant == "" || root == "" {
		return nil, fmt.Errorf("imported backup needs explicit local deny-host-mutate UUID/archive grant")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Size() > 64*1024 || st.Mode().Perm()&0022 != 0 || owner.Nlink != 1 || (owner.Uid != 0 && int(owner.Uid) != os.Geteuid()) {
		return nil, fmt.Errorf("imported source config must be trusted regular private JSON <=64KiB")
	}
	var s libvirtbackend.ImportedBackupSource
	d := json.NewDecoder(io.LimitReader(f, 64*1024+1))
	d.DisallowUnknownFields()
	if err = d.Decode(&s); err != nil {
		return nil, err
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("imported config trailing input")
	}
	if err = s.Validate(); err != nil {
		return nil, err
	}
	if s.ID != nodeID || s.UUID != grant {
		return nil, fmt.Errorf("imported config node/UUID differs from grant")
	}
	return &s, nil
}
func wireImportedColdBackup(ex *executor.Executor, s libvirtbackend.ImportedBackupSource, nodeID, observedHost, root, grant string, worker libvirtbackend.ColdMigrationWorkerConfig) error {
	if s.UUID != grant {
		return fmt.Errorf("imported collector UUID differs from grant")
	}
	c, err := libvirtbackend.NewImportedColdBackupCollector(s, executor.ColdMigrateNodeIdentity{ID: nodeID, HostUUID: observedHost}, root, worker)
	if err != nil {
		return err
	}
	ex.ColdBackupCollector = c
	ex.ColdBackupAbortVerifier = func(ctx context.Context, b store.BackupBinding) (store.BackupAbortProof, error) {
		return worker.ObserveImportedBackupAbort(ctx, s, b)
	}
	ex.AllowColdBackupUUID = map[string]struct{}{grant: {}}
	return nil
}

func wireImportedPolicyPower(ex *executor.Executor, source libvirtbackend.ImportedBackupSource, runtime host.Runtime, observeHost func() (string, error)) error {
	if source.Validate() != nil || runtime == nil || observeHost == nil || ex.PowerNodes != nil {
		return fmt.Errorf("imported policy requires exclusive local physical power binding")
	}
	ex.PowerNodes = func(id string) (executor.PowerNode, error) {
		if id != source.ID {
			return executor.PowerNode{}, fmt.Errorf("imported policy power node differs")
		}
		actual, err := observeHost()
		if err != nil || actual != source.HostUUID {
			return executor.PowerNode{}, fmt.Errorf("imported policy power physical source differs")
		}
		return executor.PowerNode{NodeID: source.ID, HostUUID: actual, Runtime: runtime}, nil
	}
	return nil
}
