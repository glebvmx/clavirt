//go:build linux

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/fssecure"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/qual"
	"github.com/glebvmx/clavirt/internal/store"
)

type LivePrecopyRuntime struct {
	mu                 sync.RWMutex
	profile            LivePrecopyProfile
	journal, ownerPath string
	owner, executable  *os.File
}

func NewLivePrecopyRuntime(p LivePrecopyProfile, journal, ownerPath string, ownerFD int) (*LivePrecopyRuntime, error) {
	if !filepath.IsAbs(journal) || filepath.Clean(journal) != journal {
		return nil, fmt.Errorf("exact live journal path required")
	}
	if err := fssecure.RequireOwnerOnly(journal); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	hash, err := sgLinkExecutableHash(exe)
	if err != nil || hash != p.WorkerSHA256 {
		exe.Close()
		return nil, fmt.Errorf("live worker self ELF pin differs")
	}
	fd, err := syscall.Dup(ownerFD)
	if err != nil {
		exe.Close()
		return nil, err
	}
	owner := os.NewFile(uintptr(fd), "live-owner")
	if err = qual.ValidateInheritedExclusive(ownerPath, owner); err != nil {
		owner.Close()
		exe.Close()
		return nil, err
	}
	return &LivePrecopyRuntime{profile: p, journal: journal, ownerPath: ownerPath, owner: owner, executable: exe}, nil
}
func (r *LivePrecopyRuntime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.executable != nil {
		r.executable.Close()
		r.executable = nil
	}
	if r.owner != nil {
		r.owner.Close()
		r.owner = nil
	}
	return nil
}
func (r *LivePrecopyRuntime) OwnerGuard() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.ownerGuard()
}
func (r *LivePrecopyRuntime) ownerGuard() error {
	if r.owner == nil || r.executable == nil {
		return fmt.Errorf("live native runtime closed")
	}
	if err := qual.ValidateInheritedExclusive(r.ownerPath, r.owner); err != nil {
		return err
	}
	hash, err := sgLinkExecutableHash(r.executable)
	if err != nil || hash != r.profile.WorkerSHA256 {
		return fmt.Errorf("live worker executable changed")
	}
	return nil
}
func (r *LivePrecopyRuntime) Prepare(ctx context.Context, vm domain.VmRecord, nodes executor.ColdMigrateNodeConfig) (executor.LiveMigrationPreparation, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out executor.LiveMigrationPreparation
	if err := r.ownerGuard(); err != nil {
		return out, err
	}
	if vm.LibvirtUUID != r.profile.UUID || !reflect.DeepEqual(nodes, r.profile.Nodes) {
		return out, fmt.Errorf("live request outside native profile")
	}
	n := coldWorkerNode{config: ColdMigrationWorkerConfig{Executable: "/proc/self/fd/4", MetadataTimeout: 30 * time.Second, TransferTimeout: 30 * time.Second}, dest: nodes.Destination}
	n.command = func(ctx context.Context) *exec.Cmd {
		c := exec.CommandContext(ctx, "/proc/self/fd/4", ColdMigrationWorkerArg)
		c.ExtraFiles = []*os.File{r.executable}
		c.Env = coldWorkerEnvironment(coldWorkerRequest{LiveProfile: &r.profile})
		return c
	}
	response, err := n.call(ctx, coldWorkerRequest{Method: "live-precopy-prepare", VM: vm, LiveProfile: &r.profile}, nil, false)
	if err != nil || response.LivePreparation == nil {
		return out, fmt.Errorf("native live preparation failed")
	}
	out = *response.LivePreparation
	in, decodeErr := decodeLivePrecopyInputs(out.NativeInputs)
	if decodeErr != nil || in.HostProfile == nil || !reflect.DeepEqual(*in.HostProfile, r.profile) || in.VmID != vm.VmID || in.Version != vm.Version || !reflect.DeepEqual(in.Nodes, nodes) {
		return executor.LiveMigrationPreparation{}, fmt.Errorf("native preparation response differs")
	}
	root, _ := json.Marshal(r.profile)
	if string(out.Profile) != string(root) || out.TimeoutSeconds != 300 || !in.ObservedAt.Equal(out.ObservedAt) || !in.ValidUntil.Equal(out.ValidUntil) {
		return executor.LiveMigrationPreparation{}, fmt.Errorf("native preparation receipt differs")
	}
	return out, r.ownerGuard()
}
func (r *LivePrecopyRuntime) Execute(ctx context.Context, vm domain.VmRecord, b store.LiveMigrationBinding, d store.LiveMigrationDispatch, guard func() error) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.ownerGuard(); err != nil {
		return err
	}
	in, decodeErr := decodeLivePrecopyInputs(d.Spec.NativeInputs)
	if decodeErr != nil || in.HostProfile == nil || !reflect.DeepEqual(*in.HostProfile, r.profile) || in.VmID != vm.VmID || in.Version != vm.Version {
		return fmt.Errorf("live sealed native profile differs")
	}
	return RunLiveMigrationWorker(ctx, r.executable, r.owner, LiveMigrationWorkerRequest{Journal: r.journal, OwnerLock: r.ownerPath, Binding: b, Dispatch: d}, guard)
}
