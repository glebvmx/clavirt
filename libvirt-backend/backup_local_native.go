//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

// Deliberately exposes no lifecycle, upload or definition methods.
type nativeLocalBackupReader struct {
	node   *coldDefinitionNode
	source LocalBackupSource
}

func openLocalBackupReader(s LocalBackupSource) (localBackupReader, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	b, err := Open("qemu:///system")
	if err != nil {
		return nil, err
	}
	valid := false
	defer func() {
		if !valid {
			b.Close()
		}
	}()
	host, err := b.HostUUID()
	if err != nil || host != s.HostUUID {
		return nil, fmt.Errorf("backup source is not this local host")
	}
	resolved, err := filepath.EvalSymlinks(s.Root)
	if err != nil || resolved != s.Root {
		return nil, fmt.Errorf("local backup root missing or symlinked")
	}
	st, err := os.Stat(s.Root)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("unsafe local backup root")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("local backup root owner differs")
	}
	pool, err := b.Conn.LookupStoragePoolByName(s.Pool)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !valid {
			pool.Free()
		}
	}()
	active, e1 := pool.IsActive()
	persistent, e2 := pool.IsPersistent()
	if e1 != nil || e2 != nil || !active || !persistent {
		return nil, fmt.Errorf("backup pool is not active/persistent")
	}
	text, err := pool.GetXMLDesc(0)
	if err != nil {
		return nil, err
	}
	var spec struct {
		Type string `xml:"type,attr"`
		Path string `xml:"target>path"`
	}
	if xml.Unmarshal([]byte(text), &spec) != nil || spec.Type != "dir" || spec.Path != s.Root {
		return nil, fmt.Errorf("local backup pool/root differ")
	}
	valid = true
	return &nativeLocalBackupReader{&coldDefinitionNode{peer: b, dest: s.metadata(), pool: pool, uuid: host}, s}, nil
}
func (n *nativeLocalBackupReader) Close() error { return n.node.Close() }
func (n *nativeLocalBackupReader) Observe(vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	if err := n.source.bind(vm); err != nil {
		return executor.BackupSourceObservation{}, err
	}
	host, err := n.node.peer.HostUUID()
	if err != nil || host != n.source.HostUUID {
		return executor.BackupSourceObservation{}, fmt.Errorf("local backup host changed")
	}
	return collectBackupSourceMetadata(n.source.metadata(), vm, n.node.backupSourceReader())
}
func (n *nativeLocalBackupReader) PeerScope(vm domain.VmRecord, paths []string) (string, error) {
	o, err := n.Observe(vm)
	if err != nil {
		return "", err
	}
	refs, err := backupPeerReadRefs(o, paths)
	if err != nil {
		return "", err
	}
	p, err := n.node.peer.CheckLocalBackupReadIsolation(context.Background(), n.source.HostUUID, vm, refs)
	if err != nil {
		return "", err
	}
	return p.SnapshotSHA256, nil
}
func (n *nativeLocalBackupReader) Read(name string, size int64, w io.Writer) error {
	return n.node.downloadBackupBytes(name, size, w)
}

func observeLocalBackupAbort(s LocalBackupSource, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, executor.ColdMigrateDefinitionObservation, error) {
	var zero executor.ColdMigrateDefinitionObservation
	if err := s.bind(vm); err != nil {
		return executor.ColdMigrateNodeIdentity{}, zero, err
	}
	b, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return executor.ColdMigrateNodeIdentity{}, zero, err
	}
	defer b.Close()
	host, err := b.HostUUID()
	if err != nil || host != s.HostUUID {
		return executor.ColdMigrateNodeIdentity{}, zero, fmt.Errorf("local abort source host differs")
	}
	n := &coldDefinitionNode{peer: b, dest: s.metadata(), uuid: host}
	before, err := n.Observe(vm.LibvirtUUID, vm.LibvirtName)
	if err != nil {
		return executor.ColdMigrateNodeIdentity{}, zero, err
	}
	after, err := n.Observe(vm.LibvirtUUID, vm.LibvirtName)
	if err != nil || before != after {
		return executor.ColdMigrateNodeIdentity{}, zero, fmt.Errorf("local abort source observation changed")
	}
	return executor.ColdMigrateNodeIdentity{ID: s.ID, HostUUID: host}, after, nil
}
