package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

// LocalBackupSource is trusted configuration for the current local owner.
// It cannot select a remote endpoint, nor grant lifecycle or archive publication.
type LocalBackupSource struct {
	executor.ColdMigrateNodeIdentity
	Pool string `json:"pool"`
	Root string `json:"root"`
}

var backupLocalName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func (s LocalBackupSource) Validate() error {
	id, err := executor.ParseAllowHostMutateUUID(s.HostUUID)
	if err != nil || id != s.HostUUID || id == "00000000-0000-0000-0000-000000000000" || !backupLocalName.MatchString(s.ID) || !backupLocalName.MatchString(s.Pool) || !filepath.IsAbs(s.Root) || filepath.Clean(s.Root) != s.Root || s.Root == "/" {
		return fmt.Errorf("invalid local backup source identity/pool/root")
	}
	return nil
}
func (s LocalBackupSource) metadata() executor.ColdMigrateDestination {
	return executor.ColdMigrateDestination{ColdMigrateNodeIdentity: s.ColdMigrateNodeIdentity, StoragePool: s.Pool, StorageRoot: s.Root}
}
func (s LocalBackupSource) bind(vm domain.VmRecord) error {
	if err := s.Validate(); err != nil {
		return err
	}
	return backupSourceIdentity(s.ColdMigrateNodeIdentity, vm)
}

type localBackupReader interface {
	Observe(domain.VmRecord) (executor.BackupSourceObservation, error)
	PeerScope(domain.VmRecord, []string) (string, error)
	Read(string, int64, io.Writer) error
	Close() error
}
type localBackupFactory func(LocalBackupSource) (localBackupReader, error)

// Observations remain metadata-only. Raw reads require a fresh full graph,
// stable peer proof on both sides of IO and an independent source rehash.
func readLocalBackup(s LocalBackupSource, vm domain.VmRecord, name string, size int64, sha string, w io.Writer, n localBackupReader) error {
	if err := s.bind(vm); err != nil {
		return err
	}
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || size <= 0 || len(sha) != 64 || w == nil {
		return fmt.Errorf("invalid local backup artifact")
	}
	before, err := n.Observe(vm)
	if err != nil {
		return err
	}
	if _, err = validateBackupSourceResponse(s.metadata(), vm, &before); err != nil {
		return err
	}
	if before.MetadataSHA256 != sha {
		return fmt.Errorf("local backup metadata changed")
	}
	paths := make([]string, 0, len(before.Files))
	selected := 0
	seen := map[string]bool{}
	for _, f := range before.Files {
		if filepath.Dir(f.SourcePath) != s.Root || filepath.Clean(f.SourcePath) != f.SourcePath || seen[f.SourcePath] {
			return fmt.Errorf("local backup graph outside pool or aliased")
		}
		seen[f.SourcePath] = true
		paths = append(paths, f.SourcePath)
		if f.SourcePath == filepath.Join(s.Root, name) && f.PhysicalBytes == size {
			selected++
		}
	}
	if selected != 1 {
		return fmt.Errorf("local backup file outside observed manifest")
	}
	peer, err := n.PeerScope(vm, paths)
	if err != nil {
		return err
	}
	if len(peer) != 64 {
		return fmt.Errorf("local backup peer proof absent")
	}
	if err = n.Read(name, size, w); err != nil {
		return err
	}
	afterPeer, err := n.PeerScope(vm, paths)
	if err != nil {
		return err
	}
	if peer != afterPeer {
		return fmt.Errorf("local backup peer graph changed during read")
	}
	after, err := n.Observe(vm)
	if err != nil {
		return err
	}
	if _, err = validateBackupSourceResponse(s.metadata(), vm, &after); err != nil {
		return err
	}
	if after.MetadataSHA256 != before.MetadataSHA256 {
		return fmt.Errorf("local backup source changed during read")
	}
	return nil
}

func localBackupScope(r coldWorkerRequest) bool {
	return r.LocalBackup != nil && r.Destination == (executor.ColdMigrateDestination{}) && r.Recovery == nil && r.RecoveryResolution == nil && r.RecoveryDefinitionIntent == nil && r.RestoreTarget == nil && r.RestoreIntent == nil && r.RestoreMode == ""
}

func serveLocalBackupWorker(r coldWorkerRequest, out io.Writer, open localBackupFactory) error {
	if !localBackupScope(r) {
		return fmt.Errorf("mixed local backup worker scope")
	}
	if r.Method != "backup-local-source" && r.Method != "backup-local-download" {
		return fmt.Errorf("unknown local backup method")
	}
	if err := r.LocalBackup.bind(r.VM); err != nil {
		return err
	}
	n, err := open(*r.LocalBackup)
	if err != nil {
		return err
	}
	defer n.Close()
	if r.Method == "backup-local-download" {
		return readLocalBackup(*r.LocalBackup, r.VM, r.Name, r.File.Size, r.MetadataSHA256, out, n)
	}
	o, err := n.Observe(r.VM)
	if err != nil {
		return err
	}
	if _, err = validateBackupSourceResponse(r.LocalBackup.metadata(), r.VM, &o); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, BackupSource: &o})
}

func (c ColdMigrationWorkerConfig) ObserveLocalBackupSource(ctx context.Context, s LocalBackupSource, vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	if err := s.bind(vm); err != nil {
		return executor.BackupSourceObservation{}, err
	}
	n := coldWorkerNode{config: c}
	r, err := n.call(ctx, coldWorkerRequest{Method: "backup-local-source", LocalBackup: &s, VM: vm}, nil, false)
	if err != nil {
		return executor.BackupSourceObservation{}, err
	}
	return validateBackupSourceResponse(s.metadata(), vm, r.BackupSource)
}
func (c ColdMigrationWorkerConfig) DownloadLocalBackupSource(ctx context.Context, s LocalBackupSource, vm domain.VmRecord, o executor.BackupSourceObservation, path string, sink io.Writer) (BackupSourceReadReceipt, error) {
	var zero BackupSourceReadReceipt
	if err := s.bind(vm); err != nil {
		return zero, err
	}
	if _, err := validateBackupSourceResponse(s.metadata(), vm, &o); err != nil {
		return zero, err
	}
	if filepath.Dir(path) != s.Root || filepath.Clean(path) != path {
		return zero, fmt.Errorf("local backup path outside pool")
	}
	var size int64
	for _, f := range o.Files {
		if f.SourcePath == path {
			if size != 0 {
				return zero, fmt.Errorf("ambiguous backup file")
			}
			size = f.PhysicalBytes
		}
	}
	if size <= 0 {
		return zero, fmt.Errorf("local backup file outside observed manifest")
	}
	n := coldWorkerNode{config: c}
	return n.downloadBackupRaw(ctx, coldWorkerRequest{Method: "backup-local-download", LocalBackup: &s, VM: vm, Name: filepath.Base(path), File: executor.ColdMigrateTransferredFile{Size: size}, MetadataSHA256: o.MetadataSHA256}, size, sink)
}
