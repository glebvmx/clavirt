package executor

import (
	"context"
	"github.com/glebvmx/clavirt/internal/store"
)

func (e *Executor) ResolveBackupPolicyMetadata(ctx context.Context, id string) (store.BackupPolicyMetadataResolution, error) {
	var out store.BackupPolicyMetadataResolution
	if err := ctx.Err(); err != nil {
		return out, err
	}
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	_, b, err := e.Store.BackupPolicySlot(id)
	if err != nil {
		return out, err
	}
	if _, ok := e.AllowPolicyMetadataResolveUUID[b.VMUUID]; !ok {
		return out, denyHostMutateErr()
	}
	if _, live := e.liveOps[id]; live {
		return out, migrationOwnershipError("metadata worker still live")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	return e.Store.ResolveBackupPolicyMetadata(id, e.policyWorkerNow())
}
