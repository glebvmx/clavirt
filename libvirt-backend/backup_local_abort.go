package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type localBackupAbortObserver func(LocalBackupSource, domain.VmRecord) (executor.ColdMigrateNodeIdentity, executor.ColdMigrateDefinitionObservation, error)

func serveLocalBackupAbortWorker(r coldWorkerRequest, out io.Writer, observe localBackupAbortObserver) error {
	if r.Method != "backup-local-abort-observe" || !localBackupScope(r) {
		return fmt.Errorf("mixed local backup abort scope")
	}
	if err := r.LocalBackup.bind(r.VM); err != nil {
		return err
	}
	b := store.BackupBinding{Schema: 1, HostUUID: r.LocalBackup.HostUUID, SourceVM: r.VM}
	if err := b.Validate(); err != nil {
		return err
	}
	id, observation, err := observe(*r.LocalBackup, r.VM)
	if err != nil {
		return err
	}
	if _, err := executor.ColdBackupAbortObservation(b, id, observation); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, Identity: id, Observation: observation})
}

// No archive, volume lookup, image probe or pool/root availability is needed
// to release an owned failed-capture fence; cold persistent identity still is.
func (c ColdMigrationWorkerConfig) ObserveLocalBackupAbort(ctx context.Context, s LocalBackupSource, b store.BackupBinding) (store.BackupAbortProof, error) {
	if err := b.Validate(); err != nil {
		return store.BackupAbortProof{}, err
	}
	if err := s.bind(b.SourceVM); err != nil {
		return store.BackupAbortProof{}, err
	}
	if b.HostUUID != s.HostUUID {
		return store.BackupAbortProof{}, fmt.Errorf("local backup abort source host changed")
	}
	n := coldWorkerNode{config: c}
	r, err := n.call(ctx, coldWorkerRequest{Method: "backup-local-abort-observe", LocalBackup: &s, VM: b.SourceVM}, nil, false)
	if err != nil {
		return store.BackupAbortProof{}, err
	}
	return executor.ColdBackupAbortObservation(b, r.Identity, r.Observation)
}
