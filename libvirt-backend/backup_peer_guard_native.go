//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
)

// Local filesystem/peer proof only; callers separately bind the cold VM graph.
func (b *Backend) CheckLocalBackupReadIsolation(ctx context.Context, expectedHost string, vm domain.VmRecord, refs []importvm.ResourceRef) (importvm.BackupReadIsolation, error) {
	var out importvm.BackupReadIsolation
	actual, err := b.HostUUID()
	if err != nil || actual != expectedHost {
		return out, fmt.Errorf("backup peer backend host differs")
	}
	local, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return out, err
	}
	defer local.Close()
	id, err := local.HostUUID()
	if err != nil || id != expectedHost {
		return out, fmt.Errorf("backup peer filesystem is not local to backend")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return importvm.CheckBackupReadIsolation(ctx, importvm.Source{PeerXML: b.ImportPeerXML, PeerChain: importvm.ProbePeerChain}, vm.LibvirtUUID, vm.LibvirtName, refs)
}
