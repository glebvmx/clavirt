package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// GuestDNSBackend only runs the fixed DNS program and verifies its result.
type GuestDNSBackend interface {
	RunGuestDNS(context.Context, domain.VmRecord, string, string, []string, []string, bool, func() error) error
}

type GuestDNSRollbackBackend interface {
	RollbackGuestDNS(context.Context, domain.VmRecord, string, string, []string, []string, func() error) error
	VerifyGuestDNSRollback(context.Context, domain.VmRecord, string, string, []string, []string, func() error) error
}

type GuestDNSAbortBeforeBackend interface {
	AbortBeforeGuestDNS(context.Context, domain.VmRecord, string, string, []string, []string, func() error) error
	VerifyAbortBeforeGuestDNS(context.Context, domain.VmRecord, string, string, []string, []string, func() error) error
}

type guestDNSIntent struct {
	VMID         string   `json:"vm_id"`
	UUID         string   `json:"uuid"`
	Name         string   `json:"name"`
	NodeID       string   `json:"node_id"`
	MAC          string   `json:"mac"`
	BeforeSHA256 string   `json:"before_sha256"`
	OldDNS       []string `json:"old_dns"`
	NewDNS       []string `json:"new_dns"`
}

func validGuestDNS(servers []string) bool {
	if len(servers) == 0 || len(servers) > 4 {
		return false
	}
	seen := map[string]bool{}
	for _, value := range servers {
		address, err := netip.ParseAddr(value)
		if err != nil || !address.Is4() || address.String() != value || !address.IsGlobalUnicast() || seen[value] {
			return false
		}
		seen[value] = true
	}
	return true
}

func (e *Executor) ConfigureGuestDNS(ctx context.Context, vmID, before, token string, oldDNS, newDNS []string, version int, resume bool) (out domain.Operation, err error) {
	if e == nil || e.GuestDNS == nil || e.DenyHostMutate {
		return out, denyHostMutateErr()
	}
	if !importHash.MatchString(before) || version < 1 || token == "" || len(token) > 256 || !validGuestDNS(oldDNS) || !validGuestDNS(newDNS) || reflect.DeepEqual(oldDNS, newDNS) {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "guest DNS requires a checksum, distinct IPv4 lists, version and token"}
	}
	if existing, lookupErr := e.Store.GetOperationByClientToken(token); lookupErr == nil && (existing.Status == domain.OpSucceeded || existing.Status == domain.OpResolved) {
		var prior guestDNSIntent
		if existing.OpType != store.OpGuestDNS || existing.VmID != vmID || existing.ExpectedVmVersion == nil || *existing.ExpectedVmVersion != version || json.Unmarshal([]byte(existing.Payload), &prior) != nil || prior.BeforeSHA256 != before || !reflect.DeepEqual(prior.OldDNS, oldDNS) || !reflect.DeepEqual(prior.NewDNS, newDNS) {
			return out, &policy.Error{Code: domain.CodeConflict, Message: "guest DNS token reused for another intent"}
		}
		return existing, nil
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return out, err
	}
	if vm.State != domain.VmActive || vm.Version != version || vm.LibvirtUUID == "" || vm.Mac == "" {
		return out, fmt.Errorf("guest DNS VM binding differs")
	}
	intent := guestDNSIntent{vm.VmID, vm.LibvirtUUID, vm.Name, vm.NodeID, vm.Mac, before, oldDNS, newDNS}
	raw, err := json.Marshal(intent)
	if err != nil {
		return out, err
	}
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
	out, reused, err := e.Store.CreateOperation(store.OpGuestDNS, vmID, "guest_dns", token, payload, &version)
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
		return out, &policy.Error{Code: domain.CodeConflict, Message: "guest DNS worker still active"}
	}
	e.liveOps[out.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(out.OperationID)
	claimed, claimErr := e.Store.ClaimGuestDNS(vm, out.OperationID, payload)
	if claimErr != nil {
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
			blocked, blockErr := e.Store.BlockClaimedKeepFence(out.OperationID, vmID, "guest_dns", string(domain.CodeUnknownState), "guest DNS outcome needs original-intent recovery")
			if blockErr == nil {
				out = blocked
			} else {
				err = fmt.Errorf("guest DNS failure and journal block failure: %w", blockErr)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.DenyHostMutate || e.GuestDNS == nil {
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
		if current.Version != version || current.State != domain.VmActive || current.LibvirtUUID != intent.UUID || current.Name != intent.Name || current.NodeID != intent.NodeID || current.Mac != intent.MAC || fence != out.OperationID || op.Status != domain.OpRunning || op.Payload != payload {
			return fmt.Errorf("guest DNS claim drift")
		}
		return nil
	}
	if err = guard(); err != nil {
		return out, err
	}
	if err = e.GuestDNS.RunGuestDNS(ctx, vm, out.OperationID, before, oldDNS, newDNS, resume, guard); err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	vm.DNSServers = append([]string(nil), newDNS...)
	_, out, err = e.Store.CompleteClaimedOp(vm, version, out.OperationID)
	return out, err
}

// RollbackGuestDNS acts only on an existing fenced intent. Once rollback has
// been dispatched, recovery can only verify its result.
func (e *Executor) RollbackGuestDNS(ctx context.Context, vmID, before, token, rollbackToken string, oldDNS, newDNS []string, version int, verify bool) (domain.Operation, error) {
	return e.recoverGuestDNS(ctx, vmID, before, token, rollbackToken, oldDNS, newDNS, version, verify, "rollback")
}

func (e *Executor) AbortBeforeGuestDNS(ctx context.Context, vmID, before, token, abortToken string, oldDNS, newDNS []string, version int, verify bool) (domain.Operation, error) {
	return e.recoverGuestDNS(ctx, vmID, before, token, abortToken, oldDNS, newDNS, version, verify, "abort_before")
}

func (e *Executor) recoverGuestDNS(ctx context.Context, vmID, before, token, rollbackToken string, oldDNS, newDNS []string, version int, verify bool, direction string) (out domain.Operation, err error) {
	if e == nil || e.DenyHostMutate {
		return out, denyHostMutateErr()
	}
	rollbackBackend, rollbackOK := e.GuestDNS.(GuestDNSRollbackBackend)
	abortBackend, abortOK := e.GuestDNS.(GuestDNSAbortBeforeBackend)
	if direction == "rollback" && !rollbackOK || direction == "abort_before" && !abortOK {
		return out, denyHostMutateErr()
	}
	if !importHash.MatchString(before) || token == "" || rollbackToken == "" || rollbackToken == token || len(rollbackToken) > 256 || version < 1 || !validGuestDNS(oldDNS) || !validGuestDNS(newDNS) {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "invalid guest DNS rollback intent"}
	}
	op, err := e.Store.GetOperationByClientToken(token)
	if err != nil {
		return out, err
	}
	var intent guestDNSIntent
	if op.OpType != store.OpGuestDNS || op.VmID != vmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != version || json.Unmarshal([]byte(op.Payload), &intent) != nil || intent.BeforeSHA256 != before || !reflect.DeepEqual(intent.OldDNS, oldDNS) || !reflect.DeepEqual(intent.NewDNS, newDNS) {
		return out, &policy.Error{Code: domain.CodeConflict, Message: "guest DNS rollback differs from original intent"}
	}
	terminalStage := "guest_dns_rolled_back"
	if direction == "abort_before" {
		terminalStage = "guest_dns_aborted_before"
	}
	if op.Status == domain.OpResolved && op.Stage == terminalStage {
		if err := e.Store.CheckGuestDNSRecoveryToken(op.OperationID, rollbackToken, direction); err != nil {
			return out, err
		}
		return op, nil
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return out, err
	}
	if vm.Version != version || vm.State != domain.VmActive || vm.LibvirtUUID != intent.UUID || vm.Name != intent.Name || vm.NodeID != intent.NodeID || vm.Mac != intent.MAC {
		return out, fmt.Errorf("guest DNS rollback VM binding differs")
	}
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if _, busy := e.liveOps[op.OperationID]; busy {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "guest DNS worker still active"}
	}
	e.liveOps[op.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(op.OperationID)
	out, err = e.Store.ClaimGuestDNSRecovery(vm, op.OperationID, op.Payload, rollbackToken, direction, verify)
	if err != nil {
		return out, err
	}
	defer func() {
		if err != nil {
			blocked, blockErr := e.Store.BlockClaimedKeepFence(op.OperationID, vmID, "guest_dns_"+direction, string(domain.CodeUnknownState), "guest DNS rollback requires verification")
			if blockErr == nil {
				out = blocked
			} else {
				err = fmt.Errorf("guest DNS rollback and journal block failure: %w", blockErr)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.DenyHostMutate || e.GuestDNS == nil {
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
		original, err := e.Store.GetOperation(op.OperationID)
		if err != nil {
			return err
		}
		if current.Version != version || current.State != domain.VmActive || current.LibvirtUUID != intent.UUID || current.Name != intent.Name || current.NodeID != intent.NodeID || current.Mac != intent.MAC || fence != op.OperationID || original.Status != domain.OpRunning || original.Stage != "guest_dns_"+direction || original.Payload != op.Payload {
			return fmt.Errorf("guest DNS rollback claim drift")
		}
		return nil
	}
	if err = guard(); err != nil {
		return out, err
	}
	if direction == "abort_before" {
		if verify {
			err = abortBackend.VerifyAbortBeforeGuestDNS(ctx, vm, op.OperationID, before, oldDNS, newDNS, guard)
		} else {
			err = abortBackend.AbortBeforeGuestDNS(ctx, vm, op.OperationID, before, oldDNS, newDNS, guard)
		}
	} else if verify {
		err = rollbackBackend.VerifyGuestDNSRollback(ctx, vm, op.OperationID, before, oldDNS, newDNS, guard)
	} else {
		err = rollbackBackend.RollbackGuestDNS(ctx, vm, op.OperationID, before, oldDNS, newDNS, guard)
	}
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	_, out, err = e.Store.CompleteGuestDNSRollback(vm, version, op.OperationID)
	return out, err
}
