//go:build linux

package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"

	"github.com/glebvmx/clavirt/internal/securitygroup"
)

// SGLinkRuntime is an adapter in the existing daemon, not a new service. Its
// self ELF descriptor survives path replacement and is inherited as child FD5.
type SGLinkRuntime struct {
	mu         sync.RWMutex
	profile    securitygroup.ServerProfile
	kernel     *securitygroup.Kernel
	executable *os.File
	cold       *securitygroup.LinkColdProfile
}

func sgLinkExecutableHash(f *os.File) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Size() < 4 || st.Size() > 128<<20 || st.Mode().Perm()&0022 != 0 || sys.Uid != uint32(os.Geteuid()) {
		return "", fmt.Errorf("unsafe native worker ELF")
	}
	var magic [4]byte
	if _, err = f.ReadAt(magic[:], 0); err != nil || magic != [4]byte{127, 'E', 'L', 'F'} {
		return "", fmt.Errorf("native worker must be ELF")
	}
	h := sha256.New()
	if _, err = io.Copy(h, io.NewSectionReader(f, 0, st.Size())); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func openSGLinkSelf(p securitygroup.ServerProfile) (*os.File, error) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	hash, err := sgLinkExecutableHash(f)
	if err != nil || hash != p.WorkerSHA256 {
		f.Close()
		return nil, fmt.Errorf("native worker self ELF pin differs")
	}
	return f, nil
}
func NewSGLinkRuntime(p securitygroup.ServerProfile, kernel *securitygroup.Kernel) (*SGLinkRuntime, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.Schema != 2 || kernel == nil {
		return nil, fmt.Errorf("explicit native port runtime required")
	}
	f, err := openSGLinkSelf(p)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(p)
	var owned securitygroup.ServerProfile
	if err = json.Unmarshal(raw, &owned); err != nil {
		f.Close()
		return nil, err
	}
	return &SGLinkRuntime{profile: owned, kernel: kernel, executable: f}, nil
}
func (r *SGLinkRuntime) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.executable == nil {
		return nil
	}
	err := r.executable.Close()
	r.executable = nil
	return err
}
func (r *SGLinkRuntime) WithPolicy(ctx context.Context, plan *securitygroup.Plan, guard func() error, run func(func(context.Context, string) error) error, commit func() error) error {
	if r == nil || run == nil {
		return fmt.Errorf("native link runtime absent")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.executable == nil || r.kernel == nil {
		return fmt.Errorf("native link runtime closed")
	}
	expected := r.profile.WorkerSHA256
	if r.cold != nil {
		if plan != nil {
			return fmt.Errorf("cold runtime cannot authorize opening policy")
		}
		expected = r.cold.WorkerSHA256
	}
	hash, err := sgLinkExecutableHash(r.executable)
	if err != nil || hash != expected {
		return fmt.Errorf("native worker executable changed")
	}
	return r.kernel.WithPolicyCommit(ctx, plan, guard, func(lock *os.File) error {
		return run(func(callCtx context.Context, id string) error {
			if r.cold != nil && id != r.cold.OperationID {
				return fmt.Errorf("cold worker original intent differs")
			}
			return startSGLinkWorkerFD(callCtx, r.executable, SecurityGroupLinkWorkerRequest{OperationID: id, Profile: r.profile, Cold: r.cold}, lock)
		})
	}, commit)
}

// NativeSGLinkSelfHash is operator pin metadata; it opens no libvirt connection.
func NativeSGLinkSelfHash() (string, error) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer f.Close()
	return sgLinkExecutableHash(f)
}

// The distinct wrapper marks this runtime as closing-only at executor wiring.
// Original server profile/digest is preserved; only the new containment grant
// pins the current executable. Ordinary link dispatch remains disabled.
type SGLinkColdRuntime struct {
	*SGLinkRuntime
	grant securitygroup.LinkColdProfile
}

func (r *SGLinkColdRuntime) ColdGrant() securitygroup.LinkColdProfile { return r.grant }
func NewSGLinkColdRuntime(p securitygroup.ServerProfile, g securitygroup.LinkColdProfile, k *securitygroup.Kernel) (*SGLinkColdRuntime, error) {
	scope, err := p.Digest()
	if err != nil || p.Schema != 2 || g.Validate() != nil || g.OriginalScopeSHA256 != scope || k == nil {
		return nil, fmt.Errorf("cold runtime original scope/grant differs")
	}
	executableProfile := p
	executableProfile.WorkerSHA256 = g.WorkerSHA256
	f, err := openSGLinkSelf(executableProfile)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(p)
	var owned securitygroup.ServerProfile
	if err = json.Unmarshal(raw, &owned); err != nil {
		f.Close()
		return nil, err
	}
	grant := g
	return &SGLinkColdRuntime{SGLinkRuntime: &SGLinkRuntime{profile: owned, kernel: k, executable: f, cold: &grant}, grant: g}, nil
}
