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

func loadBootPolicy(path, grant, node string, deny, local bool) (*libvirtbackend.BootPolicyProfile, error) {
	if path == "" && grant == "" {
		return nil, nil
	}
	if path == "" || grant == "" || !deny || !local {
		return nil, fmt.Errorf("boot policy requires private profile, exact grant and local deny mode")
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
		return nil, fmt.Errorf("boot policy profile is not private owned regular file")
	}
	var p libvirtbackend.BootPolicyProfile
	d := json.NewDecoder(io.LimitReader(f, 64<<10+1))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil {
		return nil, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("trailing boot policy profile data")
	}
	if e = p.Validate(); e != nil {
		return nil, e
	}
	if p.UUID != grant || p.NodeID != node {
		return nil, fmt.Errorf("boot policy profile differs from daemon grant/node")
	}
	return &p, nil
}
