//go:build cgo && libvirt

package libvirtbackend

import (
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"libvirt.org/go/libvirt"
)

func (b *Backend) SystemDiskCapacity(disk provisioner.SystemDisk) (uint64, error) {
	return b.systemDisk(disk, 0, 0)
}

func (b *Backend) GrowSystemDisk(disk provisioner.SystemDisk, fromBytes, toBytes uint64) error {
	if fromBytes == 0 || toBytes <= fromBytes {
		return &policy.Error{Code: domain.CodeUsage, Message: "disk size must increase"}
	}
	_, err := b.systemDisk(disk, fromBytes, toBytes)
	return err
}

func (b *Backend) systemDisk(disk provisioner.SystemDisk, fromBytes, toBytes uint64) (uint64, error) {
	d, err := b.Conn.LookupDomainByUUIDString(disk.UUID)
	if err != nil {
		return 0, mapLibvirtErr(err)
	}
	defer d.Free()
	snap, err := domainSnapshot(d)
	if err != nil {
		return 0, err
	}
	if snap.Name != disk.Name || snap.UUID != disk.UUID || snap.State != "running" {
		return 0, &policy.Error{Code: domain.CodeOwnership, Message: "disk domain identity or power state differs"}
	}
	persistent, err := d.IsPersistent()
	if err != nil {
		return 0, mapLibvirtErr(err)
	}
	if !persistent {
		return 0, &policy.Error{Code: domain.CodeOwnership, Message: "persistent disk definition required"}
	}
	for _, flags := range []libvirt.DomainXMLFlags{0, libvirt.DOMAIN_XML_INACTIVE} {
		raw, err := d.GetXMLDesc(flags)
		if err != nil {
			return 0, mapLibvirtErr(err)
		}
		if err := provisioner.CheckSystemDiskXML(raw, disk, flags == 0); err != nil {
			return 0, err
		}
	}
	if disk.Data {
		if err := checkDataDependencies(d); err != nil {
			return 0, err
		}
	}
	job, err := d.GetBlockJobInfo(disk.Target(), 0)
	if err != nil {
		return 0, mapLibvirtErr(err)
	}
	if job.Type != libvirt.DOMAIN_BLOCK_JOB_TYPE_UNKNOWN {
		return 0, &policy.Error{Code: domain.CodeConflict, Message: "disk has an active block job"}
	}
	info, err := d.GetBlockInfo(disk.Path, 0)
	if err != nil {
		return 0, mapLibvirtErr(err)
	}
	if toBytes == 0 {
		return info.Capacity, nil
	}
	if info.Capacity != fromBytes {
		return 0, &policy.Error{Code: domain.CodeConflict, Message: "disk capacity differs before resize"}
	}
	if err := d.BlockResize(disk.Path, toBytes, libvirt.DOMAIN_BLOCK_RESIZE_BYTES); err != nil {
		return 0, mapLibvirtErr(err)
	}
	return toBytes, nil
}
