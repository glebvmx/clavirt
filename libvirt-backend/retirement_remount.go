//go:build linux && cgo && libvirt && clavirt_break_glass

package libvirtbackend

import (
	"os"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
)

func (b *Backend) ReadRetirementStorageIdentity(volume domain.Volume) (domain.HostShutdownFileIdentity, error) {
	file, err := os.OpenFile(volume.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return domain.HostShutdownFileIdentity{}, err
	}
	defer file.Close()
	return hostShutdownFileIdentity(file, volume.VolumeID)
}
