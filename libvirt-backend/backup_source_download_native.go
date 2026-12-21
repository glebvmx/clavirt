//go:build cgo && libvirt

package libvirtbackend

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"libvirt.org/go/libvirt"
)

// V1 conservatively supports a sole defined cold VM on the source node. General
// peer-file/alias proof is not implemented; metadata alone cannot authorize IO.
func (n *coldDefinitionNode) DownloadBackupSource(vm domain.VmRecord, name string, size int64, metadataSHA string, sink io.Writer) error {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." || size <= 0 || sink == nil || len(metadataSHA) != 64 {
		return fmt.Errorf("invalid backup source artifact")
	}
	if err := n.requireExclusiveBackupSource(vm.LibvirtUUID); err != nil {
		return err
	}
	before, err := n.ObserveBackupSource(vm)
	if err != nil {
		return err
	}
	if before.MetadataSHA256 != metadataSHA {
		return fmt.Errorf("backup source metadata changed")
	}
	path := filepath.Join(n.dest.StorageRoot, name)
	found := false
	for _, f := range before.Files {
		if f.SourcePath == path && f.PhysicalBytes == size {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("backup source file not in observed VM graph")
	}
	if err = n.downloadBackupBytes(name, size, sink); err != nil {
		return err
	}
	if err := n.requireExclusiveBackupSource(vm.LibvirtUUID); err != nil {
		return err
	}
	after, err := n.ObserveBackupSource(vm)
	if err != nil {
		return err
	}
	if after.MetadataSHA256 != before.MetadataSHA256 {
		return fmt.Errorf("backup source changed during raw read")
	}
	return nil
}

// Caller supplies cold metadata and peer exclusion before and after this IO.
func (n *coldDefinitionNode) downloadBackupBytes(name string, size int64, sink io.Writer) error {
	path := filepath.Join(n.dest.StorageRoot, name)
	vol, err := n.pool.LookupStorageVolByName(name)
	if err != nil {
		return err
	}
	defer vol.Free()
	actual, err := vol.GetPath()
	if err != nil || actual != path {
		return fmt.Errorf("backup source volume path differs")
	}
	stream, err := n.peer.Conn.NewStream(0)
	if err != nil {
		return err
	}
	defer stream.Free()
	finished := false
	defer func() {
		if !finished {
			_ = stream.Abort()
		}
	}()
	if err = vol.Download(stream, 0, 0, 0); err != nil {
		return err
	}
	w := &exactBackupSink{writer: sink, hash: sha256.New(), size: size}
	err = stream.RecvAll(func(_ *libvirt.Stream, p []byte) (int, error) { return w.Write(p) })
	if err != nil {
		finished = true
		return err
	} // RecvAll already aborted on failure.
	if w.count != size {
		return fmt.Errorf("backup raw source shorter than physical bytes")
	}
	if err = stream.Finish(); err != nil {
		return err
	}
	finished = true
	// Rehash the source independently after delivering the bytes.
	if err = n.VerifyFile(name, size, hex.EncodeToString(w.hash.Sum(nil))); err != nil {
		return err
	}
	return nil
}

func (n *coldDefinitionNode) requireExclusiveBackupSource(uuid string) error {
	domains, err := n.peer.Conn.ListAllDomains(0)
	if err != nil {
		return err
	}
	defer func() {
		for _, d := range domains {
			_ = d.Free()
		}
	}()
	if len(domains) != 1 {
		return fmt.Errorf("backup raw source v1 requires sole defined VM")
	}
	actual, err := domains[0].GetUUIDString()
	if err != nil || actual != uuid {
		return fmt.Errorf("backup source peer exclusion unknown")
	}
	return nil
}

// Definition also requires the conservative sole-domain peer exclusion.
func (n *coldDefinitionNode) ExclusiveRestoreDomain(uuid string) error {
	return n.requireExclusiveBackupSource(uuid)
}
