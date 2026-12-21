package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type importedBackupAbortObserver func(ImportedBackupSource, domain.VmRecord) (executor.ColdMigrateNodeIdentity, executor.ColdMigrateDefinitionObservation, error)

func serveImportedBackupAbort(r coldWorkerRequest, out io.Writer, observe importedBackupAbortObserver) error {
	clean := coldWorkerRequest{Version: r.Version, Method: r.Method, ImportedBackup: r.ImportedBackup, VM: r.VM}
	if r.Method != "backup-imported-abort-observe" || r.ImportedBackup == nil || !reflect.DeepEqual(r, clean) {
		return fmt.Errorf("mixed imported abort scope")
	}
	if _, err := r.ImportedBackup.inventory(r.VM); err != nil {
		return err
	}
	b := store.BackupBinding{Schema: 1, HostUUID: r.ImportedBackup.HostUUID, SourceVM: r.VM}
	if err := b.Validate(); err != nil {
		return err
	}
	id, o, err := observe(*r.ImportedBackup, r.VM)
	if err != nil {
		return err
	}
	if _, err = executor.ColdBackupAbortObservation(b, id, o); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, Identity: id, Observation: o})
}
func (c ColdMigrationWorkerConfig) ObserveImportedBackupAbort(ctx context.Context, s ImportedBackupSource, b store.BackupBinding) (store.BackupAbortProof, error) {
	if err := b.Validate(); err != nil {
		return store.BackupAbortProof{}, err
	}
	if _, err := s.inventory(b.SourceVM); err != nil {
		return store.BackupAbortProof{}, err
	}
	if b.HostUUID != s.HostUUID {
		return store.BackupAbortProof{}, fmt.Errorf("imported abort host differs")
	}
	n := coldWorkerNode{config: c}
	r, err := n.call(ctx, coldWorkerRequest{Method: "backup-imported-abort-observe", ImportedBackup: &s, VM: b.SourceVM}, nil, false)
	if err != nil {
		return store.BackupAbortProof{}, err
	}
	return executor.ColdBackupAbortObservation(b, r.Identity, r.Observation)
}
