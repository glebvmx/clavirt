//go:build libvirt

package main

import (
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/executor"
	"io"
	"os"
	"syscall"
)

func loadAdoption(path, node string, deny, local bool) (*executor.AdoptionProfile, error) {
	if path == "" {
		return nil, nil
	}
	if !deny || !local || node == "" {
		return nil, fmt.Errorf("adoption requires local deny mode and node identity")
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
		return nil, fmt.Errorf("adoption profile is not private owned regular file")
	}
	var p executor.AdoptionProfile
	d := json.NewDecoder(io.LimitReader(f, 64<<10+1))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil {
		return nil, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("trailing adoption profile data")
	}
	if e = p.Validate(); e != nil {
		return nil, e
	}
	if p.NodeID != node {
		return nil, fmt.Errorf("adoption profile differs from daemon node")
	}
	return &p, nil
}
