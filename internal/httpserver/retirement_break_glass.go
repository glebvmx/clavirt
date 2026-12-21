//go:build clavirt_break_glass

package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/glebvmx/clavirt/internal/store"

	"github.com/glebvmx/clavirt/internal/domain"
)

type EmergencyRetirementGrant struct {
	ProjectID string                        `json:"project_id"`
	Authority string                        `json:"authority_sha256"`
	HostUUID  string                        `json:"host_uuid"`
	Commit    string                        `json:"source_commit"`
	Expires   time.Time                     `json:"expires_at"`
	Targets   []EmergencyRetirementVM       `json:"targets"`
	Children  *store.ChildRetirementReceipt `json:"retired_children,omitempty"`
}

type EmergencyRetirementVM struct {
	ID      string                   `json:"vm_id"`
	UUID    string                   `json:"vm_uuid"`
	Version int                      `json:"version"`
	OS      bool                     `json:"os"`
	Data    []string                 `json:"data_volume_ids"`
	Remount *store.RetirementRemount `json:"zfs_remount,omitempty"`
}

func (s *Server) RunEmergencyRetirement(ctx context.Context, grant EmergencyRetirementGrant, digest string) error {
	p := s.Project
	if p == nil || p.HostCheck == nil || p.Policy.HostUUID == "lab-fake" || p.HostCheck() != nil ||
		grant.ProjectID != p.Policy.ID || grant.Authority != p.Policy.Authority() || grant.HostUUID != p.Policy.HostUUID {
		return fmt.Errorf("emergency GC project or host authority differs")
	}
	if !domain.RetirementWindowOpen(grant.Expires) || time.Until(grant.Expires) > time.Hour || (len(grant.Targets) == 0) == (grant.Children == nil) {
		return fmt.Errorf("emergency GC requires targets and an open window of at most one hour")
	}
	seen := make(map[string]bool)
	for _, target := range grant.Targets {
		if target.ID == "" || target.UUID == "" || target.Version < 1 || seen[target.ID] || (!target.OS && len(target.Data) == 0) {
			return fmt.Errorf("invalid or duplicate emergency GC VM")
		}
		if target.Remount != nil && (!target.OS || !target.Remount.Valid()) {
			return fmt.Errorf("ZFS remount recovery requires an original OS GC and exact device and dataset identities")
		}
		seen[target.ID] = true
		volumes := make(map[string]bool)
		for _, id := range target.Data {
			if id == "" || volumes[id] {
				return fmt.Errorf("invalid or duplicate emergency GC DATA volume")
			}
			volumes[id] = true
		}
	}

	ex := s.API.Ex
	payload, err := json.Marshal(grant)
	if err != nil {
		return err
	}
	token := p.intentToken("retirement-break-glass", digest)
	approval, replay, err := ex.Store.CreateOperation("retirement_break_glass", "", "approval", token, string(payload), nil)
	if err != nil {
		return err
	}
	if replay {
		return fmt.Errorf("emergency GC approval already consumed as %s; inspect its original operations", approval.OperationID)
	}
	if _, err := ex.Store.UpdateOperation(approval.OperationID, domain.OpSucceeded, "consumed", "", "", ""); err != nil {
		return err
	}
	log.Printf("emergency GC consumed approval=%s manifest=%s", approval.OperationID, digest)

	if grant.Children != nil {
		id, err := ex.RecordRetiredChildren(ctx, *grant.Children, p.intentToken("retired-children", digest))
		if err == nil {
			log.Printf("retirement receipt applied operation=%s", id)
		}
		return err
	}
	var failures []error
	for _, target := range grant.Targets {
		if ctx.Err() != nil || !domain.RetirementWindowOpen(grant.Expires) {
			failures = append(failures, fmt.Errorf("emergency GC window closed"))
			break
		}
		if err := s.collectEmergencyRetirementVM(ctx, target, grant.Expires, approval.OperationID); err != nil {
			log.Printf("emergency GC vm=%s: %v", target.ID, err)
			failures = append(failures, fmt.Errorf("%s: %w", target.ID, err))
		}
	}
	return errors.Join(failures...)
}

func (s *Server) collectEmergencyRetirementVM(ctx context.Context, target EmergencyRetirementVM, until time.Time, approvalID string) error {
	ex := s.API.Ex
	vm, err := ex.Store.GetVM(target.ID)
	if err != nil {
		return err
	}
	wantState := domain.VmDestroyed
	if target.OS {
		wantState = domain.VmQuarantined
	}
	if vm.Version != target.Version || vm.LibvirtUUID != target.UUID || vm.State != wantState || !vm.RetainDataRetirement {
		return fmt.Errorf("emergency GC VM version, UUID or retirement state changed")
	}
	if fence, err := ex.Store.FencingOpID(vm.VmID); err != nil || fence != "" {
		return fmt.Errorf("emergency GC VM fence exists or is unavailable")
	}

	version := vm.Version
	if target.OS {
		var op domain.Operation
		if target.Remount == nil {
			token := s.Project.intentToken("retirement-gc", fmt.Sprintf("gc/%s/%d", vm.VmID, vm.Version))
			op, err = ex.CollectEmergencyOS(vm.VmID, version, token, until)
		} else {
			op, err = ex.ResumeRemountedRetiredGC(ctx, vm.VmID, version, *target.Remount, approvalID, until)
		}
		if err != nil {
			return err
		}
		log.Printf("emergency GC OS vm=%s operation=%s", vm.VmID, op.OperationID)
		version++
	}
	var failures []error
	for _, id := range target.Data {
		index := slices.IndexFunc(vm.RetiredData, func(d domain.RetiredData) bool { return d.VolumeID == id })
		if index < 0 || vm.RetiredData[index].Held || vm.RetiredData[index].Collected {
			failures = append(failures, fmt.Errorf("DATA %s held, collected or outside the recorded retirement", id))
			continue
		}
		if err := ex.CollectEmergencyDATA(ctx, vm.VmID, id, version, until); err != nil {
			return errors.Join(append(failures, err)...)
		}
		log.Printf("emergency GC DATA vm=%s volume=%s", vm.VmID, id)
		version++
	}
	return errors.Join(failures...)
}
