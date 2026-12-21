//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"time"
)

// CheckLocalRestorePeerIsolation never applies local stat/QEMU probes to a
// remote filesystem. Both observed backend and local libvirt host must match.
// Callers still need their journal lease, cold owner and target byte proofs.
func (b *Backend) CheckLocalRestorePeerIsolation(ctx context.Context, expectedHost string, vm domain.VmRecord, paths []string) (importvm.RestoreIsolation, error) {
	var out importvm.RestoreIsolation
	actual, err := b.HostUUID()
	if err != nil || actual != expectedHost {
		return out, fmt.Errorf("restore peer backend host differs")
	}
	local, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return out, err
	}
	defer local.Close()
	id, err := local.HostUUID()
	if err != nil || id != expectedHost {
		return out, fmt.Errorf("restore peer filesystem is not local to backend")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return importvm.CheckRestoreIsolation(ctx, importvm.Source{PeerXML: b.ImportPeerXML, PeerChain: importvm.ProbePeerChain}, vm.LibvirtUUID, vm.LibvirtName, paths)
}
func (n *coldDefinitionNode) CheckRestorePeerIsolation(vm domain.VmRecord, paths []string) error {
	local, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return err
	}
	id, err := local.HostUUID()
	local.Close()
	if err != nil {
		return err
	}
	if id != n.dest.HostUUID {
		// Remote TLS V1 retains its conservative sole-domain guard. There is no
		// local path/key heuristic or silent cross-host filesystem probe.
		return n.requireExclusiveBackupSource(vm.LibvirtUUID)
	}
	_, err = n.peer.CheckLocalRestorePeerIsolation(context.Background(), n.dest.HostUUID, vm, paths)
	return err
}
