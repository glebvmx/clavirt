package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
)

func (s *Server) projectRetiredData(ctx context.Context, vmID, volumeID, action string, body map[string]any) (int, map[string]any) {
	ex := s.API.Ex
	if action == "retirement" {
		vm, err := ex.Store.GetVM(vmID)
		if err != nil {
			return mapErr(err)
		}
		i := slices.IndexFunc(vm.RetiredData, func(data domain.RetiredData) bool { return data.VolumeID == volumeID })
		if i < 0 {
			return 404, errProject("not_found", "retired DATA unavailable")
		}
		data := vm.RetiredData[i]
		reason := "host_authority_unavailable"
		if data.Collected || data.Held || s.Project.HostCheck != nil && s.Project.HostCheck() == nil {
			reason = ex.ReadRetiredDataGCReason(ctx, vm, data)
		}
		return 200, map[string]any{"volume_id": volumeID, "vm_version": vm.Version,
			"held": data.Held, "not_before": data.NotBefore, "collected": data.Collected, "reason": reason}
	}
	version, err := expectVersion(body)
	if err != nil {
		return 400, errProject("usage", "expected VM version required")
	}
	op, err := ex.SetRetiredDataHold(vmID, volumeID, version, body["client_token"].(string), action == "hold")
	if err != nil {
		return opResult(op, err)
	}
	audit, err := ex.Store.ListOperationAudit(op.OperationID)
	if err != nil {
		return mapErr(err)
	}
	for _, entry := range audit {
		if entry.Event != store.RetiredDataHoldEvent {
			continue
		}
		var result map[string]any
		if err := json.Unmarshal([]byte(entry.Payload), &result); err != nil {
			return mapErr(err)
		}
		code, out := opResult(op, nil)
		out["retired_data"] = result
		return code, out
	}
	return 503, errProject("unavailable", "original hold result unavailable")
}

func (s *Server) sweepRetiredData(ctx context.Context) error {
	ex := s.API.Ex
	vms, err := ex.Store.ListVMs()
	if err != nil {
		return err
	}
	now := ex.Policy.Clock()
	var failures []error
	for _, vm := range vms {
		if vm.State != domain.VmDestroyed {
			continue
		}
		for _, data := range vm.RetiredData {
			if ctx.Err() != nil {
				return errors.Join(failures...)
			}
			if data.Held || data.Collected || !(now >= data.NotBefore) {
				continue
			}
			if s.Project == nil || s.Project.HostCheck == nil || s.Project.HostCheck() != nil {
				return errors.New("project host authority unavailable")
			}
			if err := ex.CollectRetiredData(ctx, vm.VmID, data.VolumeID); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}
