package main

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/executor"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

func loadLiveMigration(path, grant, node string, deny, native, authenticated bool) (*libvirtbackend.LivePrecopyProfile, error) {
	p, err := libvirtbackend.LoadLivePrecopyProfile(path)
	if err != nil {
		return nil, err
	}
	if p == nil && grant == "" {
		return nil, nil
	}
	if p == nil || grant == "" || !deny || !native || !authenticated || p.Nodes.Source.ID != node {
		return nil, fmt.Errorf("live migration requires explicit authenticated stage profile, local node, deny-host-mutate and separate UUID grant")
	}
	uuid, err := executor.ParseAllowHostMutateUUID(grant)
	if err != nil || uuid != p.UUID {
		return nil, fmt.Errorf("live migration UUID grant differs from stage profile")
	}
	return p, nil
}
