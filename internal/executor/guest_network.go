package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	"reflect"
)

type GuestNetworkBinding struct {
	StaticAssignment *securitygroup.IPGrant `json:"static_assignment,omitempty"`
	ProfileSHA256    string                 `json:"profile_sha256"`
	VMID             string                 `json:"vm_id"`
	UUID             string                 `json:"uuid"`
	Name             string                 `json:"name"`
	NodeID           string                 `json:"node_id"`
	HostUUID         string                 `json:"host_uuid"`
	ExpectedVersion  int                    `json:"expected_version"`
	XMLSHA256        string                 `json:"xml_sha256"`
}
type ConfiguredGuestNetwork interface {
	Binding() GuestNetworkBinding
	Preview(context.Context) (map[string]any, error)
	Run(context.Context, string, bool, func() error) error
}

func (e *Executor) PreviewGuestNetwork(ctx context.Context, vmID string) (map[string]any, error) {
	if e == nil || !e.DenyHostMutate || e.ConfiguredGuestNetwork == nil {
		return nil, denyHostMutateErr()
	}
	b := e.ConfiguredGuestNetwork.Binding()
	if _, ok := e.AllowGuestNetworkUUID[b.UUID]; !ok || b.VMID != vmID || b.UUID == DemoLibvirtUUID {
		return nil, denyHostMutateErr()
	}
	if _, bad := neighborLibvirtUUID[b.UUID]; bad {
		return nil, denyHostMutateErr()
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.ConfiguredGuestNetwork == nil || !reflect.DeepEqual(e.ConfiguredGuestNetwork.Binding(), b) {
			return denyHostMutateErr()
		}
		if _, ok := e.AllowGuestNetworkUUID[b.UUID]; !ok || !e.DenyHostMutate {
			return denyHostMutateErr()
		}
		vm, err := e.Store.GetVM(vmID)
		if err != nil {
			return err
		}
		fence, err := e.Store.FencingOpID(vmID)
		if err != nil {
			return err
		}
		if fence != "" || vm.Version != b.ExpectedVersion || vm.State != domain.VmActive || !vm.DataProtected || vm.LibvirtUUID != b.UUID || vm.Name != b.Name || vm.NodeID != b.NodeID {
			return fmt.Errorf("guest preview VM binding or fence differs")
		}
		if b.StaticAssignment != nil {
			if err := e.Store.CheckGuestNetworkIPAssignment(vm, *b.StaticAssignment); err != nil {
				return err
			}
		}
		return guestNetworkInventory(vm, b)
	}
	if err := check(); err != nil {
		return nil, err
	}
	preview, err := e.ConfiguredGuestNetwork.Preview(ctx)
	if err != nil {
		return nil, err
	}
	if err = check(); err != nil {
		return nil, err
	}
	return preview, nil

}

func (e *Executor) ConfigureGuestNetwork(ctx context.Context, vmID, profile, token string, version int, resume bool) (out domain.Operation, err error) {
	if e == nil || !e.DenyHostMutate || e.ConfiguredGuestNetwork == nil {
		return out, denyHostMutateErr()
	}
	provider := e.ConfiguredGuestNetwork
	b := provider.Binding()
	if _, ok := e.AllowGuestNetworkUUID[b.UUID]; !ok {
		return out, denyHostMutateErr()
	}
	if b.UUID == DemoLibvirtUUID || b.UUID == "" || b.VMID != vmID {
		return out, denyHostMutateErr()
	}
	if _, bad := neighborLibvirtUUID[b.UUID]; bad {
		return out, denyHostMutateErr()
	}
	if profile != b.ProfileSHA256 || !importHash.MatchString(profile) || version != b.ExpectedVersion || version < 1 || token == "" || len(token) > 256 {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "guest maintenance binding/version/token required"}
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
	out, reused, err := e.Store.CreateOperation(store.OpGuestNetwork, vmID, "guest_network", token, payload, &version)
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
		return out, &policy.Error{Code: domain.CodeConflict, Message: "guest worker still active"}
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
	if guestNetworkInventory(vm, b) != nil || vm.Version != version || vm.State != domain.VmActive || !vm.DataProtected || vm.LibvirtUUID != b.UUID || vm.Name != b.Name || vm.NodeID != b.NodeID {
		if !reused || out.Status == domain.OpPending {
			fence, fenceErr := e.Store.FencingOpID(vmID)
			if fenceErr == nil && fence != out.OperationID {
				return e.failOp(out.OperationID, fmt.Errorf("guest VM must be pinned, protected and active"))
			}
		}
		return out, fmt.Errorf("guest recovery VM binding changed")
	}
	claimed, claimErr := e.Store.ClaimGuestNetwork(vm, out.OperationID, payload)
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
			blocked, blockErr := e.Store.BlockClaimedKeepFence(out.OperationID, vmID, "guest_network", string(domain.CodeUnknownState), "guest outcome needs original-intent recovery")
			if blockErr == nil {
				out = blocked
			} else {
				err = fmt.Errorf("guest failure and journal block failure: %w", blockErr)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !e.DenyHostMutate || e.ConfiguredGuestNetwork == nil || !reflect.DeepEqual(e.ConfiguredGuestNetwork.Binding(), b) {
			return denyHostMutateErr()
		}
		if _, ok := e.AllowGuestNetworkUUID[b.UUID]; !ok {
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
		if guestNetworkInventory(current, b) != nil || current.Version != version || current.State != domain.VmActive || !current.DataProtected || current.LibvirtUUID != b.UUID || current.Name != b.Name || current.NodeID != b.NodeID || fence != out.OperationID || op.Status != domain.OpRunning || op.Payload != payload {
			return fmt.Errorf("guest claim drift")
		}
		if b.StaticAssignment != nil {
			return e.Store.CheckGuestNetworkIPAssignment(current, *b.StaticAssignment)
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
	// Keep the existing protected import inventory. Guest writes are not fresh
	// host-file discovery or a byte-consistent backup; do not invent new disk hashes.
	_, out, err = e.Store.CompleteClaimedOp(vm, version, out.OperationID)
	return out, err
}

func guestNetworkInventory(vm domain.VmRecord, b GuestNetworkBinding) error {
	var p importvm.Preview
	if len(vm.ImportedInventory) == 0 || json.Unmarshal(vm.ImportedInventory, &p) != nil || !p.Supported || p.UUID != b.UUID || p.Name != b.Name || p.NodeID != b.NodeID || p.XMLSHA256 != b.XMLSHA256 {
		return fmt.Errorf("guest inventory binding differs")
	}
	return nil
}
