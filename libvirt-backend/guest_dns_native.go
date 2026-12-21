//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"libvirt.org/go/libvirt"
)

type GuestDNSBackend struct {
	backend  *Backend
	hostUUID string
}

// NewGuestDNSBackend binds the guest executor to the local project authority.
func (b *Backend) NewGuestDNSBackend(hostUUID string) (*GuestDNSBackend, error) {
	if hostUUID == "" {
		return nil, fmt.Errorf("guest DNS requires a pinned host UUID")
	}
	return &GuestDNSBackend{backend: b, hostUUID: hostUUID}, nil
}

func (g *GuestDNSBackend) RunGuestDNS(ctx context.Context, vm domain.VmRecord, opID string, beforeSHA256 string, oldDNS, newDNS []string, resume bool, guard func() error) error {
	mode := "apply"
	if resume {
		mode = "verify"
	}
	return g.runGuestDNS(ctx, vm, opID, beforeSHA256, oldDNS, newDNS, mode, guard)
}

func (g *GuestDNSBackend) RollbackGuestDNS(ctx context.Context, vm domain.VmRecord, originalOpID string, beforeSHA256 string, oldDNS, newDNS []string, guard func() error) error {
	return g.runGuestDNS(ctx, vm, originalOpID, beforeSHA256, oldDNS, newDNS, "rollback", guard)
}

func (g *GuestDNSBackend) VerifyGuestDNSRollback(ctx context.Context, vm domain.VmRecord, originalOpID string, beforeSHA256 string, oldDNS, newDNS []string, guard func() error) error {
	return g.runGuestDNS(ctx, vm, originalOpID, beforeSHA256, oldDNS, newDNS, "verify_rollback", guard)
}

func (g *GuestDNSBackend) AbortBeforeGuestDNS(ctx context.Context, vm domain.VmRecord, originalOpID string, beforeSHA256 string, oldDNS, newDNS []string, guard func() error) error {
	return g.runGuestDNS(ctx, vm, originalOpID, beforeSHA256, oldDNS, newDNS, "abort_before", guard)
}

func (g *GuestDNSBackend) VerifyAbortBeforeGuestDNS(ctx context.Context, vm domain.VmRecord, originalOpID string, beforeSHA256 string, oldDNS, newDNS []string, guard func() error) error {
	return g.runGuestDNS(ctx, vm, originalOpID, beforeSHA256, oldDNS, newDNS, "verify_abort_before", guard)
}

func (g *GuestDNSBackend) runGuestDNS(ctx context.Context, vm domain.VmRecord, opID string, beforeSHA256 string, oldDNS, newDNS []string, mode string, guard func() error) error {
	physical := func() error {
		if err := guard(); err != nil {
			return err
		}
		id, err := g.backend.HostUUID()
		if err != nil || id != g.hostUUID {
			return fmt.Errorf("guest DNS host identity differs")
		}
		guest, err := g.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
		if err != nil {
			return err
		}
		defer guest.Free()
		snapshot, err := domainSnapshot(guest)
		if err != nil || snapshot.UUID != vm.LibvirtUUID || snapshot.Name != vm.Name || snapshot.State != "running" {
			return fmt.Errorf("guest DNS domain identity differs")
		}
		persistent, err := guest.IsPersistent()
		if err != nil || !persistent {
			return fmt.Errorf("guest DNS domain persistence unknown")
		}
		inactive, err := g.backend.GetImportXML(vm.LibvirtUUID)
		if err != nil {
			return err
		}
		live, err := guest.GetXMLDesc(0)
		if err != nil {
			return err
		}
		return checkGuestDNSXML(vm, inactive, live)
	}
	payload, err := json.Marshal(map[string]any{"mode": mode, "operation_id": opID, "mac": vm.Mac, "before_sha256": beforeSHA256, "old_dns": oldDNS, "new_dns": newDNS})
	if err != nil {
		return err
	}
	rpc := func(command string, args any) (json.RawMessage, error) {
		guest, err := g.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
		if err != nil {
			return nil, err
		}
		defer guest.Free()
		raw, _ := json.Marshal(map[string]any{"execute": command, "arguments": args})
		reply, err := guest.QemuAgentCommand(string(raw), libvirt.DomainQemuAgentCommandTimeout(5), 0)
		if err != nil || len(reply) > 32<<10 {
			return nil, fmt.Errorf("guest DNS RPC outcome unknown")
		}
		var envelope struct {
			Return json.RawMessage `json:"return"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal([]byte(reply), &envelope) != nil || len(envelope.Return) == 0 || len(envelope.Error) != 0 {
			return nil, fmt.Errorf("guest DNS RPC refused or malformed")
		}
		return envelope.Return, nil
	}
	result, err := runFixedGuestAgent(ctx, payload, guestDNSScript, physical, rpc)
	if err != nil {
		return err
	}
	var proof struct {
		Mode         string   `json:"mode"`
		BeforeSHA256 string   `json:"before_sha256"`
		AfterSHA256  string   `json:"after_sha256"`
		DNS          []string `json:"dns"`
	}
	expectedDNS := newDNS
	if mode == "rollback" || mode == "verify_rollback" || mode == "abort_before" || mode == "verify_abort_before" {
		expectedDNS = oldDNS
	}
	if json.Unmarshal(result, &proof) != nil || proof.Mode != mode || proof.BeforeSHA256 != beforeSHA256 || !copyHash.MatchString(proof.AfterSHA256) || !reflect.DeepEqual(proof.DNS, expectedDNS) {
		return fmt.Errorf("guest DNS postimage proof differs")
	}
	return physical()
}
