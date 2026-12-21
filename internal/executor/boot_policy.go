package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type BootPolicyBinding = store.BootPolicyBinding

type ConfiguredBootPolicy interface {
	Binding() BootPolicyBinding
	Preview(context.Context) (map[string]any, error)
	Run(context.Context, string, bool, func() error) error
}

func (e *Executor) PreviewBootPolicy(ctx context.Context, vmID string) (map[string]any, error) {
	if e == nil || !e.DenyHostMutate || e.ConfiguredBootPolicy == nil {
		return nil, denyHostMutateErr()
	}
	b := e.ConfiguredBootPolicy.Binding()
	if _, ok := e.AllowBootPolicyUUID[b.UUID]; !ok || b.VMID != vmID {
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
	if bootPolicyInventory(vm, b) != nil || fence != "" || vm.Version != b.ExpectedVersion || vm.State != b.State || !vm.DataProtected || vm.LibvirtUUID != b.UUID || vm.Name != b.Name || vm.LibvirtName != b.Name || vm.NodeID != b.NodeID {
		return nil, fmt.Errorf("boot policy preview VM binding or fence differs")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	provider := e.ConfiguredBootPolicy
	preview, err := provider.Preview(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !e.DenyHostMutate || e.ConfiguredBootPolicy == nil || e.ConfiguredBootPolicy.Binding() != b {
		return nil, denyHostMutateErr()
	}
	if _, ok := e.AllowBootPolicyUUID[b.UUID]; !ok {
		return nil, denyHostMutateErr()
	}
	current, err := e.Store.GetVM(vmID)
	if err != nil {
		return nil, err
	}
	afterFence, err := e.Store.FencingOpID(vmID)
	if err != nil {
		return nil, err
	}
	if afterFence != "" || current.Version != vm.Version || current.State != vm.State || current.NodeID != vm.NodeID || current.Name != vm.Name || current.LibvirtName != vm.LibvirtName || current.LibvirtUUID != vm.LibvirtUUID || !current.DataProtected || bootPolicyInventory(current, b) != nil {
		return nil, fmt.Errorf("boot policy preview claim drift")
	}
	return preview, nil
}

func (e *Executor) ConfigureBootPolicy(ctx context.Context, vmID, profile, token string, version int, resume bool) (out domain.Operation, err error) {
	if e == nil || !e.DenyHostMutate || e.ConfiguredBootPolicy == nil {
		return out, denyHostMutateErr()
	}
	provider := e.ConfiguredBootPolicy
	binding := provider.Binding()
	return e.configureBootPolicy(ctx, vmID, profile, token, version, resume, provider, &bootPolicyRunHooks{before: func() error {
		if e.ConfiguredBootPolicy == nil || e.ConfiguredBootPolicy.Binding() != binding {
			return denyHostMutateErr()
		}
		return nil
	}})
}

// Private parent restrictions; no public caller callback/provider is accepted.
type bootPolicyRunHooks struct {
	before  func() error
	claimed func(string) error
}

func (e *Executor) configureBootPolicy(ctx context.Context, vmID, profile, token string, version int, resume bool, provider ConfiguredBootPolicy, hooks *bootPolicyRunHooks) (out domain.Operation, err error) {
	if e == nil || !e.DenyHostMutate || provider == nil || hooks == nil || hooks.before == nil {
		return out, denyHostMutateErr()
	}
	if err = hooks.before(); err != nil {
		return out, err
	}
	b := provider.Binding()
	if _, ok := e.AllowBootPolicyUUID[b.UUID]; !ok {
		return out, denyHostMutateErr()
	}
	if b.UUID == "" || b.VMID != vmID {
		return out, denyHostMutateErr()
	}
	if profile != b.ProfileSHA256 || !importHash.MatchString(profile) || version != b.ExpectedVersion || version < 1 || token == "" || len(token) > 256 {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "boot policy configuration binding/version/token required"}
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
	out, reused, err := e.Store.CreateOperation(store.OpBootPolicy, vmID, "boot_policy", token, payload, &version)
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
		return out, &policy.Error{Code: domain.CodeConflict, Message: "boot policy worker still active"}
	}
	e.liveOps[out.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(out.OperationID)
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		if reused {
			return out, err
		}
		return e.failOp(out.OperationID, err)
	}
	if bootPolicyInventory(vm, b) != nil || vm.Version != version || vm.State != b.State || !vm.DataProtected || vm.LibvirtUUID != b.UUID || vm.Name != b.Name || vm.LibvirtName != b.Name || vm.NodeID != b.NodeID {
		if !reused || out.Status == domain.OpPending {
			fence, fenceErr := e.Store.FencingOpID(vmID)
			if fenceErr == nil && fence != out.OperationID {
				return e.failOp(out.OperationID, fmt.Errorf("boot policy VM must match pinned protected state"))
			}
		}
		return out, fmt.Errorf("boot policy recovery VM binding changed")
	}
	claimed, claimErr := e.Store.ClaimBootPolicy(vm, out.OperationID, payload)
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
			blocked, blockErr := e.Store.BlockClaimedKeepFence(out.OperationID, vmID, "boot_policy", string(domain.CodeUnknownState), "boot policy outcome needs original-intent recovery")
			if blockErr == nil {
				out = blocked
			} else {
				err = fmt.Errorf("boot policy failure and journal block failure: %w", blockErr)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !e.DenyHostMutate || provider.Binding() != b {
			return denyHostMutateErr()
		}
		if err := hooks.before(); err != nil {
			return err
		}
		if _, ok := e.AllowBootPolicyUUID[b.UUID]; !ok {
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
		if bootPolicyInventory(current, b) != nil || current.Version != version || current.State != b.State || !current.DataProtected || current.LibvirtUUID != b.UUID || current.Name != b.Name || current.LibvirtName != b.Name || current.NodeID != b.NodeID || fence != out.OperationID || op.Status != domain.OpRunning || op.Payload != payload {
			return fmt.Errorf("boot policy claim drift")
		}
		if hooks.claimed != nil {
			return hooks.claimed(out.OperationID)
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
	_, completed, completeErr := e.Store.CompleteClaimedOp(vm, version, out.OperationID)
	if completeErr != nil {
		return out, completeErr
	}
	return completed, nil
}

func bootPolicyInventory(vm domain.VmRecord, b BootPolicyBinding) error {
	var p importvm.Preview
	if len(vm.ImportedInventory) == 0 || json.Unmarshal(vm.ImportedInventory, &p) != nil || !p.Supported || p.SchemaVersion != 1 || p.Ownership != "journal_enrolled" || p.ExistingVMID != vm.VmID || (b.State != domain.VmActive && b.State != domain.VmStopped) || b.BeforeAutostart == b.Autostart || !importHash.MatchString(b.ProfileSHA256) || p.UUID != b.UUID || p.Name != b.Name || p.NodeID != b.NodeID || p.XMLSHA256 != b.BeforeXMLSHA256 {
		return fmt.Errorf("boot policy original inventory binding differs")
	}
	return nil
}
