//go:build libvirt

package main

import (
	"encoding/json"
	"fmt"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
	"io"
	"os"
	"syscall"
)

func loadGuestNetwork(path, grant, node, root string, deny, local bool) (*libvirtbackend.GuestNetworkProfile, error) {
	if path == "" && grant == "" {
		return nil, nil
	}
	if path == "" || grant == "" || !deny || !local {
		return nil, fmt.Errorf("guest network requires private profile, exact grant and local deny mode")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return nil, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Size() > 64<<10 || info.Mode().Perm()&0077 != 0 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return nil, fmt.Errorf("guest network profile is not private owned regular file")
	}
	var p libvirtbackend.GuestNetworkProfile
	d := json.NewDecoder(io.LimitReader(f, 64<<10+1))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil {
		return nil, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("trailing guest network profile data")
	}
	if e = p.Validate(); e != nil {
		return nil, e
	}
	if p.UUID != grant || p.Source.ID != node || p.Source.Root != root {
		return nil, fmt.Errorf("guest network profile differs from daemon grant/node/root")
	}
	return &p, nil
}
