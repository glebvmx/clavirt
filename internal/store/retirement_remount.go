//go:build clavirt_break_glass

package store

import (
	"slices"

	"github.com/glebvmx/clavirt/internal/domain"
)

type RetirementRemount struct {
	OriginalGCID   string `json:"original_gc_id"`
	OriginalDevice uint64 `json:"original_device"`
	CurrentDevice  uint64 `json:"current_device"`
	PoolGUID       uint64 `json:"pool_guid,string"`
	DatasetGUID    uint64 `json:"dataset_guid,string"`
}

func (r RetirementRemount) Valid() bool {
	return r.OriginalGCID != "" && r.OriginalDevice != 0 && r.CurrentDevice != 0 &&
		r.OriginalDevice != r.CurrentDevice && r.PoolGUID != 0 && r.DatasetGUID != 0
}

// ClaimRemountedRetiredGC commits the new seals and reclaims the original failed
// GC in the same transaction. Stock reconciliation can then use the new seals.
func (s *Store) ClaimRemountedRetiredGC(observed, rebound domain.VmRecord, original domain.Operation, remount RetirementRemount, approvalID string) (domain.Operation, error) {
	return s.claimRetiredGCRecovery(observed, original, func(vm domain.VmRecord, op domain.Operation) error {
		approval, err := s.getOperationLocked(approvalID)
		if err != nil {
			return err
		}
		if !remount.Valid() || op.OperationID != remount.OriginalGCID || op.Status != domain.OpFailed ||
			op.ErrorCode != string(domain.CodeOwnership) || op.ErrorMessage != "retained inventory changed since retirement" ||
			approval.OpType != "retirement_break_glass" || approval.Status != domain.OpSucceeded || approval.Stage != "consumed" ||
			!slices.Equal(vm.RetiredData, observed.RetiredData) ||
			!retirementSHA256.MatchString(rebound.RetainDataInventorySHA256) || !retirementSHA256.MatchString(rebound.RetainedDataSHA256) ||
			len(vm.RetiredData) != len(rebound.RetiredData) {
			return sgError(domain.CodeOwnership, "GC remount recovery preimage or approval differs")
		}
		for i, old := range vm.RetiredData {
			newSeal := rebound.RetiredData[i].IdentitySHA256
			if old.Collected || !retirementSHA256.MatchString(newSeal) {
				return sgError(domain.CodeOwnership, "GC remount requires intact retained DATA")
			}
			old.IdentitySHA256 = newSeal
			if old != rebound.RetiredData[i] {
				return sgError(domain.CodeOwnership, "GC remount cannot change DATA disposition")
			}
		}
		if err := s.appendLiveAuditLocked(op.OperationID, "retired_gc_zfs_remount", map[string]any{
			"approval_id": approvalID, "remount": remount,
			"inventory_before": vm.RetainDataInventorySHA256, "inventory_after": rebound.RetainDataInventorySHA256,
			"data_before": vm.RetainedDataSHA256, "data_after": rebound.RetainedDataSHA256,
			"volumes_before": vm.RetiredData, "volumes_after": rebound.RetiredData,
		}); err != nil {
			return err
		}
		vm.RetainDataInventorySHA256 = rebound.RetainDataInventorySHA256
		vm.RetainedDataSHA256 = rebound.RetainedDataSHA256
		vm.RetiredData = rebound.RetiredData
		payload, err := payloadJSON(vm)
		if err != nil {
			return err
		}
		_, err = s.db.Exec(`UPDATE vms SET payload=? WHERE vm_id=?`, payload, vm.VmID)
		return err
	})
}
