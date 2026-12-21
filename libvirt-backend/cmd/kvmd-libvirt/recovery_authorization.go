//go:build libvirt

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

func loadColdRecoveryTarget(path, grant string, nodes *executor.ColdMigrateNodeConfig) (*store.RestoreRecoveryDestination, error) {
	if path == "" {
		return nil, nil
	}
	if grant == "" || nodes == nil {
		return nil, fmt.Errorf("recovery target requires explicit configured cold restore grant")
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
		return nil, fmt.Errorf("recovery target must be trusted regular config <=64KiB")
	}
	var target store.RestoreRecoveryDestination
	dec := json.NewDecoder(io.LimitReader(f, 64*1024+1))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&target); err != nil {
		return nil, err
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("recovery config has trailing input")
	}
	if err = target.ValidateTarget(nodes.Destination.ID, nodes.Destination.HostUUID); err != nil {
		return nil, err
	}
	return &target, nil
}
func wireColdRecovery(ex *executor.Executor, nodes executor.ColdMigrateNodeConfig, target store.RestoreRecoveryDestination, work, stage string, worker libvirtbackend.ColdMigrationWorkerConfig) error {
	if err := nodes.Validate(); err != nil {
		return err
	}
	if err := target.ValidateTarget(nodes.Destination.ID, nodes.Destination.HostUUID); err != nil {
		return err
	}
	input, err := libvirtbackend.NewColdRecoveryInputs(nodes.Destination, work, worker)
	if err != nil {
		return err
	}
	staging, err := libvirtbackend.NewColdRecoveryTarget(nodes.Destination, work, stage, worker)
	if err != nil {
		return err
	}
	transfer, err := libvirtbackend.NewColdRecoveryTransfer(nodes.Destination, work, stage, worker)
	if err != nil {
		return err
	}
	definition, err := libvirtbackend.NewColdRecoveryDefinition(nodes.Destination, work, stage, worker)
	if err != nil {
		return err
	}
	resolver, err := libvirtbackend.NewColdRecoveryResolver(nodes.Destination, worker)
	if err != nil {
		return err
	}
	ex.ColdRecoveryDestination = &target
	ex.ColdRecoveryInputs = input
	ex.ColdRecoveryTarget = staging
	ex.ColdRecoveryTransfer = transfer
	ex.ColdRecoveryDefinition = definition
	ex.ColdRecoveryResolver = resolver
	return nil
}
