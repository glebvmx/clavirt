//go:build libvirt

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

func loadCopyProfile(path, grant, node, root string, deny, local bool) (*libvirtbackend.CopyProfile, error) {
	if path == "" && grant == "" {
		return nil, nil
	}
	u, err := executor.ParseAllowHostMutateUUID(grant)
	if path == "" || err != nil || u != grant || !deny || !local {
		return nil, fmt.Errorf("copy needs private profile, exact UUID grant, deny-host-mutate and local libvirt")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := s.Sys().(*syscall.Stat_t)
	if !ok || !s.Mode().IsRegular() || s.Size() > 256<<10 || s.Mode().Perm()&0077 != 0 || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
		return nil, fmt.Errorf("copy profile must be private owned regular file")
	}
	var p libvirtbackend.CopyProfile
	d := json.NewDecoder(io.LimitReader(f, 256<<10+1))
	d.DisallowUnknownFields()
	if err = d.Decode(&p); err != nil {
		return nil, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("trailing copy config")
	}
	if err = p.Validate(); err != nil {
		return nil, err
	}
	if p.Binding().VM.LibvirtUUID != grant || p.Source.ID != node || p.Source.Root != root {
		return nil, fmt.Errorf("copy profile differs from daemon identity/root/grant")
	}
	return &p, nil
}
func wireCopy(ex *executor.Executor, p libvirtbackend.CopyProfile, host, grant string, w libvirtbackend.ColdMigrationWorkerConfig) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if !ex.DenyHostMutate || p.Source.HostUUID != host || p.Binding().VM.LibvirtUUID != grant {
		return fmt.Errorf("copy physical identity/grant differs")
	}
	provider, err := libvirtbackend.NewConfiguredCopy(p, w)
	if err != nil {
		return err
	}
	ex.ConfiguredCopy = provider
	ex.AllowPrepareCopyUUID = map[string]struct{}{grant: {}}
	return nil
}
