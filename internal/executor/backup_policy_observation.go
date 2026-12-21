package executor

import "github.com/glebvmx/clavirt/internal/store"

// Protected primary process live map complements coherent journal telemetry.
// Neither observation is an execution grant or completed policy.
func (e *Executor) ObserveBackupPolicySlot(id string) (store.BackupPolicySlotObservation, error) {
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	out, err := e.Store.ObserveBackupPolicySlot(id)
	if err != nil {
		return out, err
	}
	_, out.WorkerLive = e.liveOps[id]
	if out.State == "active" && !out.WorkerLive {
		out.State, out.Reason = "unknown", "worker_not_live"
	}
	return out, nil
}
