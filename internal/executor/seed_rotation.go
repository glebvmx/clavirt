package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type SeedRotationBinding struct {
	ProfileSHA256   string `json:"profile_sha256"`
	VMID            string `json:"vm_id"`
	UUID            string `json:"uuid"`
	Name            string `json:"name"`
	NodeID          string `json:"node_id"`
	HostUUID        string `json:"host_uuid"`
	ExpectedVersion int    `json:"expected_version"`
}
type ConfiguredSeedRotation interface {
	Binding() SeedRotationBinding
	Preview(context.Context) (map[string]any, error)
	Run(context.Context, string, bool, func() error) error
}

func (e *Executor) PreviewSeedKey(ctx context.Context, vmID string) (map[string]any, error) {
	if e == nil || !e.DenyHostMutate || e.ConfiguredSeedRotation == nil {
		return nil, denyHostMutateErr()
	}
	b := e.ConfiguredSeedRotation.Binding()
	if _, ok := e.AllowSeedRotationUUID[b.UUID]; !ok || b.VMID != vmID || b.UUID == DemoLibvirtUUID {
		return nil, denyHostMutateErr()
	}
	if _, bad := neighborLibvirtUUID[b.UUID]; bad {
		return nil, denyHostMutateErr()
	}
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return nil, err
	}
	fence, err := e.Store.FencingOpID(vmID)
	if err != nil {
		return nil, err
	}
	if fence != "" || vm.Version != b.ExpectedVersion || vm.State != domain.VmStopped || !vm.DataProtected || vm.LibvirtUUID != b.UUID || vm.Name != b.Name || vm.NodeID != b.NodeID {
		return nil, fmt.Errorf("seed preview VM binding or fence differs")
	}
	return e.ConfiguredSeedRotation.Preview(ctx)
}

func (e *Executor) RotateSeedKey(ctx context.Context, vmID, profile, token string, version int, resume bool) (out domain.Operation, err error) {
	if e == nil || !e.DenyHostMutate || e.ConfiguredSeedRotation == nil {
		return out, denyHostMutateErr()
	}
	provider := e.ConfiguredSeedRotation
	b := provider.Binding()
	if _, ok := e.AllowSeedRotationUUID[b.UUID]; !ok {
		return out, denyHostMutateErr()
	}
	if b.UUID == DemoLibvirtUUID || b.UUID == "" || b.VMID != vmID {
		return out, denyHostMutateErr()
	}
	if _, bad := neighborLibvirtUUID[b.UUID]; bad {
		return out, denyHostMutateErr()
	}
	if profile != b.ProfileSHA256 || !importHash.MatchString(profile) || version != b.ExpectedVersion || version < 1 || token == "" || len(token) > 256 {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "seed rotation binding/version/token required"}
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	raw, _ := json.Marshal(b)
	payload := string(raw)
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if resume {
		if _, err = e.Store.GetOperationByClientToken(token); err != nil {
			e.liveMu.Unlock()
			return out, err
		}
	}
	out, reused, err := e.Store.CreateOperation(store.OpSeedRotation, vmID, "seed_rotation", token, payload, &version)
	if err != nil {
		e.liveMu.Unlock()
		return out, err
	}
	if reused && (out.Status == domain.OpSucceeded || !resume) {
		e.liveMu.Unlock()
		return out, nil
	}
	if _, busy := e.liveOps[out.OperationID]; busy {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "seed worker still active"}
	}
	e.liveOps[out.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(out.OperationID)
	if e.ImportSource == nil {
		if reused {
			return out, denyHostMutateErr()
		}
		return e.failOp(out.OperationID, denyHostMutateErr())
	}
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		if reused {
			return out, err
		}
		return e.failOp(out.OperationID, err)
	}
	if vm.Version != version || vm.State != domain.VmStopped || !vm.DataProtected || vm.LibvirtUUID != b.UUID || vm.Name != b.Name || vm.NodeID != b.NodeID {
		if !reused || out.Status == domain.OpPending {
			fence, fenceErr := e.Store.FencingOpID(vmID)
			if fenceErr == nil && fence != out.OperationID {
				return e.failOp(out.OperationID, fmt.Errorf("seed VM must be pinned, protected and stopped"))
			}
		}
		return out, fmt.Errorf("seed recovery VM binding changed")
	}
	claimed, claimErr := e.Store.ClaimSeedRotation(vm, out.OperationID, payload)
	if claimErr != nil {
		// Admission failed before provider invocation. Do not strand a fresh,
		// unfenced pending intent; never fail a previously fenced recovery.
		if !reused {
			fence, fenceErr := e.Store.FencingOpID(vmID)
			if fenceErr == nil && fence != out.OperationID {
				return e.failOp(out.OperationID, claimErr)
			}
		}
		return out, claimErr
	}
	out = claimed
	defer func() {
		if err != nil {
			blocked, blockErr := e.Store.BlockClaimedKeepFence(out.OperationID, vmID, "seed_rotation", string(domain.CodeUnknownState), "seed outcome needs original-intent recovery")
			if blockErr == nil {
				out = blocked
			} else {
				err = fmt.Errorf("seed failure and journal block failure: %w", blockErr)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !e.DenyHostMutate || e.ImportSource == nil || e.ConfiguredSeedRotation == nil || e.ConfiguredSeedRotation.Binding() != b {
			return denyHostMutateErr()
		}
		if _, ok := e.AllowSeedRotationUUID[b.UUID]; !ok {
			return denyHostMutateErr()
		}
		current, err := e.Store.GetVM(vmID)
		if err != nil {
			return err
		}
		fence, err := e.Store.FencingOpID(vmID)
		if err != nil {
			return err
		}
		op, err := e.Store.GetOperation(out.OperationID)
		if err != nil {
			return err
		}
		if current.Version != version || current.State != domain.VmStopped || !current.DataProtected || current.LibvirtUUID != b.UUID || current.Name != b.Name || current.NodeID != b.NodeID || fence != out.OperationID || op.Status != domain.OpRunning || op.Payload != payload {
			return fmt.Errorf("seed claim drift")
		}
		return nil
	}
	if err = guard(); err != nil {
		return out, err
	}
	if err = provider.Run(ctx, out.OperationID, resume, guard); err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	p, err := e.discoverImport(b.UUID, &vm)
	if err != nil {
		return out, err
	}
	if !p.Supported || p.State != "shutoff" || p.UUID != b.UUID || p.Name != b.Name || p.NodeID != b.NodeID {
		return out, fmt.Errorf("rotated seed inventory unsupported or drifted")
	}
	vm.ImportedInventory, err = json.Marshal(p)
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	_, out, err = e.Store.CompleteClaimedOp(vm, version, out.OperationID)
	return out, err
}
