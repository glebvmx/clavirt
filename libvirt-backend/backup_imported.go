package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
)

// ImportedBackupSource is a separate trusted, local, read-only source profile.
// No pool is invented for adopted files; it cannot configure restore or copy.
type ImportedBackupSource struct {
	executor.ColdMigrateNodeIdentity
	UUID         string `json:"uuid"`
	Root         string `json:"root"`
	RootUID      uint32 `json:"root_uid"`
	RootIdentity string `json:"root_identity"`
}

var importedFileIdentity = regexp.MustCompile(`^[0-9]+:[1-9][0-9]*$`)

func (s ImportedBackupSource) Validate() error {
	id, err := executor.ParseAllowHostMutateUUID(s.HostUUID)
	uuid, e := executor.ParseAllowHostMutateUUID(s.UUID)
	if err != nil || e != nil || id != s.HostUUID || uuid != s.UUID || id == "00000000-0000-0000-0000-000000000000" || uuid == "00000000-0000-0000-0000-000000000000" || !backupLocalName.MatchString(s.ID) || !filepath.IsAbs(s.Root) || filepath.Clean(s.Root) != s.Root || len(s.Root) > 4096 || s.Root == "/" || strings.ContainsAny(s.Root, "\\\x00") || !importedFileIdentity.MatchString(s.RootIdentity) {
		return fmt.Errorf("invalid imported backup source scope")
	}
	return nil
}
func (s ImportedBackupSource) contains(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && strings.HasPrefix(path, s.Root+"/") && !strings.ContainsAny(path, "\\\x00")
}
func (s ImportedBackupSource) metadata() executor.ColdMigrateDestination {
	// Metadata identity only. Never validate/use as a remote pool destination.
	return executor.ColdMigrateDestination{ColdMigrateNodeIdentity: s.ColdMigrateNodeIdentity, StorageRoot: s.Root}
}
func (s ImportedBackupSource) inventory(vm domain.VmRecord) (importvm.Preview, error) {
	if vm.State != domain.VmStopped {
		return importvm.Preview{}, fmt.Errorf("imported capture requires stopped source")
	}
	return s.graphInventory(vm)
}

// Graph validation only; policy metadata observations independently require
// active/normalON native state. This never opens a raw capture channel.
func (s ImportedBackupSource) graphInventory(vm domain.VmRecord) (importvm.Preview, error) {
	var p importvm.Preview
	if s.Validate() != nil || backupSourceIdentity(s.ColdMigrateNodeIdentity, vm) != nil || vm.LibvirtUUID != s.UUID || len(vm.ImportedInventory) == 0 || len(vm.ImportedInventory) > 1<<20 || json.Unmarshal(vm.ImportedInventory, &p) != nil || p.SchemaVersion != 1 || !p.Supported || p.UUID != s.UUID || p.Name != vm.LibvirtName || p.NodeID != s.ID || p.Ownership != "journal_enrolled" || !copyHash.MatchString(p.XMLSHA256) || p.Firmware != "bios" || len(p.Files) == 0 || len(p.Files) > 128 || len(p.Disks) == 0 || len(p.Disks) > 16 {
		return p, fmt.Errorf("imported backup requires matching full adopted BIOS inventory")
	}
	seen := map[string]bool{}
	for _, f := range p.Files {
		if f.Role == "host_emulator" {
			continue
		}
		if (f.Role != "disk" && f.Role != "backing_dependency") || !s.contains(f.Path) || !importedFileIdentity.MatchString(f.Identity) || seen[f.Path] || f.Protection != "external_protected" {
			return p, fmt.Errorf("unsupported or unbound adopted backup file")
		}
		seen[f.Path] = true
	}
	if len(seen) == 0 {
		return p, fmt.Errorf("adopted DATA graph absent")
	}
	return p, nil
}

type importedBackupFactory func(ImportedBackupSource) (localBackupReader, error)

func importedBackupScope(r coldWorkerRequest) bool {
	clean := coldWorkerRequest{Version: r.Version, Method: r.Method, ImportedBackup: r.ImportedBackup, VM: r.VM, Name: r.Name, File: r.File, MetadataSHA256: r.MetadataSHA256}
	return r.ImportedBackup != nil && reflect.DeepEqual(r, clean)
}
func serveImportedBackupWorker(r coldWorkerRequest, out io.Writer, open importedBackupFactory) error {
	if !importedBackupScope(r) || (r.Method != "backup-imported-source" && r.Method != "backup-imported-download") {
		return fmt.Errorf("mixed or unsupported imported backup scope")
	}
	if _, err := r.ImportedBackup.inventory(r.VM); err != nil {
		return err
	}
	n, err := open(*r.ImportedBackup)
	if err != nil {
		return err
	}
	defer n.Close()
	if r.Method == "backup-imported-download" {
		return readImportedBackup(*r.ImportedBackup, r.VM, r.Name, r.File.Size, r.MetadataSHA256, out, n)
	}
	o, err := n.Observe(r.VM)
	if err != nil {
		return err
	}
	if _, err = validateBackupSourceResponse(r.ImportedBackup.metadata(), r.VM, &o); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, BackupSource: &o})
}

func readImportedBackup(s ImportedBackupSource, vm domain.VmRecord, path string, size int64, sha string, w io.Writer, n localBackupReader) error {
	if _, err := s.inventory(vm); err != nil {
		return err
	}
	if !s.contains(path) || size <= 0 || !copyHash.MatchString(sha) || w == nil {
		return fmt.Errorf("invalid imported raw backup request")
	}
	before, err := n.Observe(vm)
	if err != nil {
		return err
	}
	if _, err = validateBackupSourceResponse(s.metadata(), vm, &before); err != nil {
		return err
	}
	if before.MetadataSHA256 != sha {
		return fmt.Errorf("imported backup metadata changed")
	}
	paths := make([]string, 0, len(before.Files))
	selected := 0
	seen := map[string]bool{}
	for _, f := range before.Files {
		if !s.contains(f.SourcePath) || !importedFileIdentity.MatchString(f.Identity) || seen[f.SourcePath] {
			return fmt.Errorf("imported backup graph outside scope or aliased")
		}
		seen[f.SourcePath] = true
		paths = append(paths, f.SourcePath)
		if f.SourcePath == path && f.PhysicalBytes == size {
			selected++
		}
	}
	if selected != 1 {
		return fmt.Errorf("imported raw file not in complete fresh graph")
	}
	peer, err := n.PeerScope(vm, paths)
	if err != nil {
		return err
	}
	if !copyHash.MatchString(peer) {
		return fmt.Errorf("imported peer proof absent")
	}
	if err = n.Read(path, size, w); err != nil {
		return err
	}
	afterPeer, err := n.PeerScope(vm, paths)
	if err != nil {
		return err
	}
	if afterPeer != peer {
		return fmt.Errorf("imported backup peer graph changed during read")
	}
	after, err := n.Observe(vm)
	if err != nil {
		return err
	}
	if _, err = validateBackupSourceResponse(s.metadata(), vm, &after); err != nil {
		return err
	}
	if after.MetadataSHA256 != before.MetadataSHA256 {
		return fmt.Errorf("imported backup source changed during read")
	}
	return nil
}

func (c ColdMigrationWorkerConfig) ObserveImportedBackupSource(ctx context.Context, s ImportedBackupSource, vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	if _, err := s.inventory(vm); err != nil {
		return executor.BackupSourceObservation{}, err
	}
	n := coldWorkerNode{config: c}
	r, err := n.call(ctx, coldWorkerRequest{Method: "backup-imported-source", ImportedBackup: &s, VM: vm}, nil, false)
	if err != nil {
		return executor.BackupSourceObservation{}, err
	}
	return validateBackupSourceResponse(s.metadata(), vm, r.BackupSource)
}
func (c ColdMigrationWorkerConfig) DownloadImportedBackupSource(ctx context.Context, s ImportedBackupSource, vm domain.VmRecord, o executor.BackupSourceObservation, path string, w io.Writer) (BackupSourceReadReceipt, error) {
	var zero BackupSourceReadReceipt
	if _, err := s.inventory(vm); err != nil {
		return zero, err
	}
	if _, err := validateBackupSourceResponse(s.metadata(), vm, &o); err != nil {
		return zero, err
	}
	if !s.contains(path) {
		return zero, fmt.Errorf("imported source path outside DATA root")
	}
	var size int64
	for _, f := range o.Files {
		if f.SourcePath == path {
			if size != 0 {
				return zero, fmt.Errorf("ambiguous imported source")
			}
			size = f.PhysicalBytes
		}
	}
	if size <= 0 {
		return zero, fmt.Errorf("imported file outside manifest")
	}
	n := coldWorkerNode{config: c}
	return n.downloadBackupRaw(ctx, coldWorkerRequest{Method: "backup-imported-download", ImportedBackup: &s, VM: vm, Name: path, File: executor.ColdMigrateTransferredFile{Size: size}, MetadataSHA256: o.MetadataSHA256}, size, w)
}
