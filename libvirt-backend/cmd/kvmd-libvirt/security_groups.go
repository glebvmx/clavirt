//go:build libvirt

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

func loadSecurityGroups(path, environment, node, journal string, deny, local bool, cold ...*securitygroup.LinkColdProfile) (*securitygroup.ServerProfile, error) {
	if len(cold) > 1 {
		return nil, fmt.Errorf("one cold profile only")
	}
	var recovery *securitygroup.LinkColdProfile
	if len(cold) == 1 {
		recovery = cold[0]
	}
	if recovery != nil && recovery.Validate() != nil {
		return nil, fmt.Errorf("invalid cold profile")
	}
	if path == "" && recovery != nil {
		return nil, fmt.Errorf("cold containment requires original SG profile")
	}
	if path == "" {
		if environment != "" {
			return nil, fmt.Errorf("SG environment requires profile")
		}
		return nil, nil
	}
	if !deny || !local || node == "" || (environment != "stage" && environment != "prod") {
		return nil, fmt.Errorf("SG requires explicit environment and local deny mode")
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
	rawStat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Size() > 64<<10 || st.Mode().Perm()&0077 != 0 || rawStat.Uid != uint32(os.Geteuid()) || rawStat.Nlink != 1 {
		return nil, fmt.Errorf("SG profile must be a private owned regular file")
	}
	var p securitygroup.ServerProfile
	d := json.NewDecoder(io.LimitReader(f, 64<<10+1))
	d.DisallowUnknownFields()
	if err = d.Decode(&p); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("trailing SG profile data")
	}
	if err = p.Validate(); err != nil {
		return nil, err
	}
	if recovery != nil && p.Schema != 2 {
		return nil, fmt.Errorf("cold containment requires original schema2 scope")
	}
	if p.Schema == 2 {
		expected := p.WorkerSHA256
		if recovery != nil {
			scope, _ := p.Digest()
			if recovery.OriginalScopeSHA256 != scope {
				return nil, fmt.Errorf("cold original scope differs")
			}
			expected = recovery.WorkerSHA256
		}
		hash, err := libvirtbackend.NativeSGLinkSelfHash()
		if err != nil || hash != expected {
			return nil, fmt.Errorf("native port worker ELF differs")
		}
	}
	if p.Environment != environment || p.NodeID != node || p.Journal != journal {
		return nil, fmt.Errorf("SG profile environment/node/journal differs from daemon")
	}
	return &p, nil
}

// Native reader owns an independent RO connection. Kernel construction checks
// namespace/nft identity and never changes a table. Schema2 installs an explicit
// native link worker runtime pinned to this running ELF; schema1 does not.
func wireSecurityGroups(e *executor.Executor, p securitygroup.ServerProfile, cold ...*securitygroup.LinkColdProfile) (io.Closer, error) {
	if len(cold) > 1 {
		return nil, fmt.Errorf("one cold profile only")
	}
	reader, err := libvirtbackend.NewSGPortReader(p.NodeID, p.MachineID, p.HostUUID)
	if err != nil {
		return nil, err
	}
	kernel, err := securitygroup.NewKernel(p.Namespace, "/usr/sbin/nft", p.NFTSHA256)
	if err != nil {
		reader.Close()
		return nil, err
	}
	var links []executor.SecurityGroupLinkRuntime
	var runtime *libvirtbackend.SGLinkRuntime
	if p.Schema == 2 {
		if len(cold) == 1 && cold[0] != nil {
			var closing *libvirtbackend.SGLinkColdRuntime
			closing, err = libvirtbackend.NewSGLinkColdRuntime(p, *cold[0], kernel)
			if err == nil {
				runtime = closing.SGLinkRuntime
				links = append(links, closing)
			}
		} else {
			runtime, err = libvirtbackend.NewSGLinkRuntime(p, kernel)
			if err == nil {
				links = append(links, runtime)
			}
		}
		if err != nil {
			reader.Close()
			return nil, err
		}
	}
	if err = e.ConfigureSecurityGroups(p, reader, reader, kernel, links...); err != nil {
		if runtime != nil {
			runtime.Close()
		}
		reader.Close()
		return nil, err
	}
	return sgRuntimeClosers{reader, runtime}, nil
}

// Close the pinned self FD and independent RO reader together on daemon exit.
type sgRuntimeClosers struct {
	reader io.Closer
	links  *libvirtbackend.SGLinkRuntime
}

func (c sgRuntimeClosers) Close() error {
	if c.links != nil {
		c.links.Close()
	}
	return c.reader.Close()
}

func loadSGLinkColdProfile(path string) (*securitygroup.LinkColdProfile, error) {
	if path == "" {
		return nil, nil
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
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Size() > 8<<10 || st.Mode().Perm()&0077 != 0 || raw.Uid != uint32(os.Geteuid()) || raw.Nlink != 1 {
		return nil, fmt.Errorf("cold grant must be a private owned regular file")
	}
	var g securitygroup.LinkColdProfile
	d := json.NewDecoder(io.LimitReader(f, 8<<10+1))
	d.DisallowUnknownFields()
	if err = d.Decode(&g); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("trailing cold grant data")
	}
	if err = g.Validate(); err != nil {
		return nil, err
	}
	return &g, nil
}
