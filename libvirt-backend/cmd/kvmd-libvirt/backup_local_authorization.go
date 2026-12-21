//go:build libvirt

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/store"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

func loadLocalBackupSource(path, nodeID, grant, root string, deny, local bool) (*libvirtbackend.LocalBackupSource, error) {
	if path == "" {
		return nil, nil
	}
	if !deny || !local || grant == "" || root == "" {
		return nil, fmt.Errorf("local backup source requires explicit backup grant/root, deny-host-mutate and local qemu:///system")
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
	if !ok || !st.Mode().IsRegular() || st.Size() > 64*1024 || st.Mode().Perm()&0022 != 0 || (owner.Uid != 0 && int(owner.Uid) != os.Geteuid()) {
		return nil, fmt.Errorf("local backup source must be trusted regular config <=64KiB")
	}
	var source libvirtbackend.LocalBackupSource
	d := json.NewDecoder(io.LimitReader(f, 64*1024+1))
	d.DisallowUnknownFields()
	if err = d.Decode(&source); err != nil {
		return nil, err
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("local backup config has trailing input")
	}
	if err = source.Validate(); err != nil {
		return nil, err
	}
	if source.ID != nodeID {
		return nil, fmt.Errorf("local backup source differs from daemon node")
	}
	return &source, nil
}

func wireLocalColdBackup(ex *executor.Executor, source libvirtbackend.LocalBackupSource, nodeID, observedHost, root, grant string, worker libvirtbackend.ColdMigrationWorkerConfig) error {
	collector, err := libvirtbackend.NewLocalColdBackupCollector(source, executor.ColdMigrateNodeIdentity{ID: nodeID, HostUUID: observedHost}, root, worker)
	if err != nil {
		return err
	}
	ex.ColdBackupCollector = collector
	ex.ColdBackupAbortVerifier = func(ctx context.Context, b store.BackupBinding) (store.BackupAbortProof, error) {
		return worker.ObserveLocalBackupAbort(ctx, source, b)
	}
	ex.AllowColdBackupUUID = map[string]struct{}{grant: {}}
	return nil
}

// A local-only policy needs the same fresh physical identity as configured
// migration power routing. Never replace an existing resolver or invent a peer.
func wireLocalPolicyPower(ex *executor.Executor, source libvirtbackend.LocalBackupSource, runtime host.Runtime, observeHost func() (string, error)) error {
	if ex.PowerNodes != nil {
		return nil
	}
	if source.Validate() != nil || runtime == nil || observeHost == nil {
		return fmt.Errorf("local policy power binding unavailable")
	}
	ex.PowerNodes = func(id string) (executor.PowerNode, error) {
		if id != source.ID {
			return executor.PowerNode{}, fmt.Errorf("local policy power node differs")
		}
		actual, err := observeHost()
		if err != nil || actual != source.HostUUID {
			return executor.PowerNode{}, fmt.Errorf("local policy power physical host differs")
		}
		return executor.PowerNode{NodeID: source.ID, HostUUID: actual, Runtime: runtime}, nil
	}
	return nil
}
