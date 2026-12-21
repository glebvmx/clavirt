//go:build linux

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

func (r *LivePrecopyRuntime) ControlProfile() json.RawMessage {
	r.mu.RLock()
	defer r.mu.RUnlock()
	raw, _ := json.Marshal(r.profile)
	return raw
}
func (r *LivePrecopyRuntime) controlMetadata(ctx context.Context, method string, vm domain.VmRecord, b store.LiveMigrationBinding, d store.LiveMigrationDispatch) (coldWorkerResponse, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out coldWorkerResponse
	if err := r.ownerGuard(); err != nil {
		return out, err
	}
	n := coldWorkerNode{config: ColdMigrationWorkerConfig{Executable: "/proc/self/fd/4", MetadataTimeout: 30 * time.Second, TransferTimeout: 30 * time.Second}, dest: r.profile.Nodes.Destination}
	n.command = func(ctx context.Context) *exec.Cmd {
		c := exec.CommandContext(ctx, "/proc/self/fd/4", ColdMigrationWorkerArg)
		c.ExtraFiles = []*os.File{r.executable}
		c.Env = coldWorkerEnvironment(coldWorkerRequest{LiveProfile: &r.profile})
		return c
	}
	return n.call(ctx, coldWorkerRequest{Method: method, VM: vm, LiveProfile: &r.profile, LiveBinding: &b, LiveDispatch: &d}, nil, false)
}
func (r *LivePrecopyRuntime) SourceJobActive(ctx context.Context, vm domain.VmRecord, b store.LiveMigrationBinding, d store.LiveMigrationDispatch) (bool, error) {
	response, err := r.controlMetadata(ctx, "live-precopy-source-job", vm, b, d)
	if err != nil || response.LiveSourceJob == nil {
		return false, fmt.Errorf("original live source job metadata unavailable")
	}
	return *response.LiveSourceJob, nil
}
func (r *LivePrecopyRuntime) ObserveOutcome(ctx context.Context, vm domain.VmRecord, b store.LiveMigrationBinding, d store.LiveMigrationDispatch) (store.LiveMigrationOutcomeProof, error) {
	response, err := r.controlMetadata(ctx, "live-precopy-outcome", vm, b, d)
	if err != nil || response.LiveOutcome == nil {
		return store.LiveMigrationOutcomeProof{}, fmt.Errorf("original live outcome metadata unavailable")
	}
	return *response.LiveOutcome, nil
}
func liveControlBindings(vm domain.VmRecord, b store.LiveMigrationBinding, d store.LiveMigrationDispatch, current LivePrecopyProfile) (livePrecopyInputs, error) {
	in, err := decodeLivePrecopyInputsMode(d.Spec.NativeInputs, false)
	if err != nil {
		return in, err
	}
	if err = b.Validate(); err != nil {
		return in, err
	}
	if err = d.Spec.Validate(); err != nil {
		return in, err
	}
	if err = current.Validate(); err != nil {
		return in, err
	}
	raw, _ := json.Marshal(b)
	old := in.Nodes
	now := current.Nodes
	if d.OperationID == "" || d.BindingSHA256 != livePrecopyHash(string(raw)) || in.HostProfile.UUID != b.LibvirtUUID || current.UUID != b.LibvirtUUID || in.VmID != b.VmID || in.Version != b.ExpectedVersion || vm.VmID != b.VmID || vm.LibvirtUUID != b.LibvirtUUID || vm.LibvirtName != b.LibvirtName || vm.Version != b.ExpectedVersion || vm.NodeID != b.SourceNode || old.Source != now.Source || old.Destination.ColdMigrateNodeIdentity != now.Destination.ColdMigrateNodeIdentity || old.Destination.Endpoint != now.Destination.Endpoint || old.Destination.StoragePool != now.Destination.StoragePool || old.Destination.StorageRoot != now.Destination.StorageRoot {
		return in, fmt.Errorf("original live control route/VM differs")
	}
	return in, nil
}

func (r *LivePrecopyRuntime) Abort(ctx context.Context, vm domain.VmRecord, b store.LiveMigrationBinding, d store.LiveMigrationDispatch, abort store.LiveMigrationAbortDispatch, guard func() error) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.ownerGuard(); err != nil {
		return err
	}
	profile, _ := json.Marshal(r.profile)
	if string(profile) != string(abort.Profile) {
		return fmt.Errorf("original abort profile differs")
	}
	return RunLiveMigrationWorker(ctx, r.executable, r.owner, LiveMigrationWorkerRequest{Journal: r.journal, OwnerLock: r.ownerPath, Binding: b, Dispatch: d, Abort: &abort}, guard)
}
