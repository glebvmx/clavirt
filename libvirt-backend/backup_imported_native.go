//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"golang.org/x/sys/unix"
)

type nativeImportedBackupReader struct {
	source ImportedBackupSource
	b      *Backend
	node   *coldDefinitionNode
	files  map[string]executor.BackupSourceFile
	last   string
}

func openImportedBackupReader(s ImportedBackupSource) (localBackupReader, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	b, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return nil, err
	}
	host, err := b.HostUUID()
	if err != nil || host != s.HostUUID {
		b.Close()
		return nil, fmt.Errorf("imported source is not this physical host")
	}
	root, err := openImportedRoot(s)
	if err != nil {
		b.Close()
		return nil, err
	}
	unix.Close(root)
	return &nativeImportedBackupReader{source: s, b: b, node: &coldDefinitionNode{peer: b, dest: s.metadata(), uuid: host}}, nil
}
func (n *nativeImportedBackupReader) Close() error { return n.b.Close() }
func (n *nativeImportedBackupReader) Observe(vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	var zero executor.BackupSourceObservation
	old, err := n.source.inventory(vm)
	if err != nil {
		return zero, err
	}
	host, err := n.b.HostUUID()
	if err != nil || host != n.source.HostUUID {
		return zero, fmt.Errorf("imported source physical host changed")
	}
	before, err := n.node.Observe(vm.LibvirtUUID, vm.LibvirtName)
	if err != nil {
		return zero, err
	}
	if !before.Present || before.State != "shutoff" || before.Autostart || before.AutostartOnce || archiveHash([]byte(before.XML)) != old.XMLSHA256 {
		return zero, fmt.Errorf("imported source is not matching cold adopted definition")
	}
	expected := map[string]string{}
	for _, f := range old.Files {
		if f.Role != "host_emulator" {
			expected[f.Path] = f.Identity
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p, err := importvm.Discover(ctx, importvm.Source{NodeID: n.source.ID, AllowMachinePartition: true, XML: n.b.GetImportXML, Lookup: func(uuid string) (string, string, error) { o, e := n.b.LookupByUUID(uuid); return o.Name, o.State, e }, ImageInfo: func(ctx context.Context, path, format string) (importvm.ImageInfo, error) {
		return probeImportedBackupImage(ctx, n.source, expected, path, format, importvm.ProbeImage)
	}}, vm.LibvirtUUID)
	if err != nil {
		return zero, err
	}
	files, err := importedBackupFiles(n.source, vm, p)
	if err != nil {
		return zero, err
	}
	o, err := collectBackupSourceMetadata(n.source.metadata(), vm, backupSourceReader{observe: n.node.Observe, refresh: func() error { return nil }, file: func(path, role, format string) (executor.BackupSourceFile, error) {
		f, ok := files[path]
		if !ok {
			return f, fmt.Errorf("unobserved imported file")
		}
		return f, nil
	}, pathAllowed: func(path string) bool { _, ok := files[path]; return ok && n.source.contains(path) }, network: func(name string) (string, error) { return n.b.ColdMigrateNetworkXML("network", name) }, bridge: func(name string) (string, error) { return n.b.ColdMigrateNetworkXML("bridge", name) }})
	if err != nil {
		return zero, err
	}
	if o.DomainXML != before.XML {
		return zero, fmt.Errorf("imported source changed during discovery")
	}
	n.files = files
	n.last = o.MetadataSHA256
	return o, nil
}
func (n *nativeImportedBackupReader) PeerScope(vm domain.VmRecord, paths []string) (string, error) {
	prior := n.last
	o, err := n.Observe(vm)
	if err != nil {
		return "", err
	}
	if prior == "" || prior != o.MetadataSHA256 {
		return "", fmt.Errorf("imported source changed before peer proof")
	}
	refs, err := backupPeerReadRefs(o, paths)
	if err != nil {
		return "", err
	}
	p, err := n.b.CheckLocalBackupReadIsolation(context.Background(), n.source.HostUUID, vm, refs)
	if err != nil {
		return "", err
	}
	return p.SnapshotSHA256, nil
}
func (n *nativeImportedBackupReader) Read(path string, size int64, w io.Writer) error {
	f, ok := n.files[path]
	if !ok || f.PhysicalBytes != size {
		return fmt.Errorf("imported raw file not in fresh graph")
	}
	return readImportedFileBytes(n.source, f, w)
}

// Abort proof deliberately needs no DATA root, image, pool or archive access.
func observeImportedBackupAbort(s ImportedBackupSource, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, executor.ColdMigrateDefinitionObservation, error) {
	var zero executor.ColdMigrateDefinitionObservation
	if _, err := s.inventory(vm); err != nil {
		return executor.ColdMigrateNodeIdentity{}, zero, err
	}
	b, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return executor.ColdMigrateNodeIdentity{}, zero, err
	}
	defer b.Close()
	host, err := b.HostUUID()
	if err != nil || host != s.HostUUID {
		return executor.ColdMigrateNodeIdentity{}, zero, fmt.Errorf("imported abort host differs")
	}
	n := coldDefinitionNode{peer: b, dest: s.metadata(), uuid: host}
	before, err := n.Observe(vm.LibvirtUUID, vm.LibvirtName)
	if err != nil {
		return executor.ColdMigrateNodeIdentity{}, zero, err
	}
	after, err := n.Observe(vm.LibvirtUUID, vm.LibvirtName)
	if err != nil || before != after {
		return executor.ColdMigrateNodeIdentity{}, zero, fmt.Errorf("imported abort observation changed")
	}
	return s.ColdMigrateNodeIdentity, before, nil
}
