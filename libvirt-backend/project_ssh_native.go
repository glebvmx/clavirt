//go:build cgo && libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"libvirt.org/go/libvirt"
)

func (b *Backend) GuestSSHKeys(vm domain.VmRecord, change []string, remove bool) ([]string, error) {
	d, err := b.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return nil, err
	}
	defer d.Free()
	name, err := d.GetName()
	if err != nil || name != vm.Name {
		return nil, fmt.Errorf("SSH domain identity mismatch")
	}
	active, err := d.IsActive()
	if err != nil || !active {
		return nil, fmt.Errorf("inactive SSH domain")
	}
	if len(change) == 0 {
		return d.AuthorizedSSHKeysGet("ansible", 0)
	}
	flags := libvirt.DOMAIN_AUTHORIZED_SSH_KEYS_SET_APPEND
	if remove {
		flags = libvirt.DOMAIN_AUTHORIZED_SSH_KEYS_SET_REMOVE
	}
	return nil, d.AuthorizedSSHKeysSet("ansible", change, flags)
}
