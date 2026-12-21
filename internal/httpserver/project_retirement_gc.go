package httpserver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// RunRetirementGC runs within the project daemon's existing exclusive owner lock.
func (s *Server) RunRetirementGC(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := s.sweepRetiredVMs(ctx); err != nil {
			log.Printf("project retirement GC: %v", err)
		}
		if err := s.sweepRetiredData(ctx); err != nil {
			log.Printf("project retired DATA GC: %v", err)
		}
		if err := s.sweepRetiredSSDData(ctx); err != nil {
			log.Printf("project retired SSD DATA GC: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) sweepRetiredVMs(ctx context.Context) error {
	ex := s.API.Ex
	vms, err := ex.Store.ListVMs()
	if err != nil {
		return err
	}
	var failures []error
	for _, vm := range vms {
		if ctx.Err() != nil {
			break
		}
		if vm.State != domain.VmQuarantined || !vm.RetainDataRetirement || vm.QuarantineStartedAt == nil {
			continue
		}
		retention := vm.EffectiveRetirementRetention()
		if !retention.Valid() {
			failures = append(failures, fmt.Errorf("%s: invalid retirement retention", vm.VmID))
			continue
		}
		if elapsed := ex.Policy.Clock() - *vm.QuarantineStartedAt; math.IsInf(elapsed, 0) || !(elapsed >= float64(retention.OSSeconds)) {
			continue
		}
		if s.Project == nil || s.Project.HostCheck == nil || s.Project.HostCheck() != nil {
			return fmt.Errorf("project host authority unavailable")
		}
		if err := s.collectRetiredVM(vm); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", vm.VmID, err))
		}
	}
	return errors.Join(failures...)
}

func (s *Server) collectRetiredVM(vm domain.VmRecord) error {
	ex := s.API.Ex
	token := s.Project.intentToken("retirement-gc", fmt.Sprintf("gc/%s/%d", vm.VmID, vm.Version))
	prior, err := ex.Store.GetOperationByClientToken(token)
	if err == nil {
		if prior.OpType != domain.OpGC || prior.VmID != vm.VmID || prior.ExpectedVmVersion == nil || *prior.ExpectedVmVersion != vm.Version {
			return fmt.Errorf("GC intent identity differs")
		}
		if prior.Status == domain.OpRunning || prior.Status == domain.OpBlocked {
			_, err = ex.ReconcileRetiredGC(vm.VmID, prior.OperationID)
			return err
		}
		return fmt.Errorf("GC %s status %s requires journal review", prior.OperationID, prior.Status)
	}
	var pe *policy.Error
	if !errors.As(err, &pe) || pe.Code != domain.CodeNotFound {
		return err
	}
	fence, err := ex.Store.FencingOpID(vm.VmID)
	if err != nil || fence != "" {
		return err
	}
	op, err := ex.GCIfDue(vm.VmID, vm.Version, token)
	if err == nil {
		log.Printf("project retirement GC completed vm=%s operation=%s", vm.VmID, op.OperationID)
	}
	return err
}

func (s *Server) sweepRetiredSSDData(ctx context.Context) error {
	if s.Project == nil || s.Project.Policy.SecondaryData == nil {
		return nil
	}
	ex := s.API.Ex
	schedules, _, err := ex.Store.ListOperations(s.Project.Policy.SecondaryData.VMID, "succeeded",
		string(store.OpScheduleSSDDataErase), "", 2)
	if err != nil || len(schedules) == 0 {
		return err
	}
	if len(schedules) != 1 || s.Project.HostCheck == nil || s.Project.HostCheck() != nil {
		return fmt.Errorf("SSD retirement authority or schedule differs")
	}
	return ex.CollectSSDDataErase(ctx, schedules[0])
}
