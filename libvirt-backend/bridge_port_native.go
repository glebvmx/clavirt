//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"libvirt.org/go/libvirt"
)

func (b *Backend) BridgePortDomain(vm domain.VmRecord, apply *bool, attachment *provisioner.ProjectAttachments) error {
	return b.withUUIDDomain(host.MutateHandle{UUID: vm.LibvirtUUID}, func(d *libvirt.Domain) error {
		name, err := d.GetName()
		if err != nil || name != vm.Name || name != attachment.VMName || (vm.LibvirtName != "" && vm.LibvirtName != name) {
			return fmt.Errorf("bridge port domain identity differs")
		}
		state, _, err := d.GetState()
		if err != nil || state != libvirt.DOMAIN_SHUTOFF {
			return fmt.Errorf("bridge port requires a shut-off domain")
		}
		persistent, err := d.IsPersistent()
		if err != nil || !persistent {
			return fmt.Errorf("bridge port requires a persistent domain")
		}
		flags := libvirt.DOMAIN_XML_INACTIVE
		if apply != nil && len(attachment.Ports) > 1 {
			flags |= libvirt.DOMAIN_XML_SECURE
		}
		raw, err := d.GetXMLDesc(flags)
		if err != nil {
			return err
		}
		var definition struct {
			Interfaces []struct {
				MAC struct {
					Address string `xml:"address,attr"`
				} `xml:"mac"`
				Source struct {
					Network string `xml:"network,attr"`
				} `xml:"source"`
			} `xml:"devices>interface"`
			Disks []struct {
				Device string `xml:"device,attr"`
				Source struct {
					File string `xml:"file,attr"`
				} `xml:"source"`
			} `xml:"devices>disk"`
		}
		if xml.Unmarshal([]byte(raw), &definition) != nil {
			return fmt.Errorf("invalid bridge port domain XML")
		}
		primary := 0
		for _, iface := range definition.Interfaces {
			if iface.MAC.Address == vm.Mac && iface.Source.Network == vm.NetworkName {
				primary++
			}
		}
		if primary != 1 || vm.Mac == "" || vm.NetworkName == "" {
			return fmt.Errorf("bridge port primary interface binding differs")
		}
		paths := map[string]bool{}
		for _, disk := range definition.Disks {
			if disk.Device == "disk" {
				if disk.Source.File == "" || paths[disk.Source.File] {
					return fmt.Errorf("bridge port found an unexpected disk")
				}
				paths[disk.Source.File] = true
			}
		}
		data, os := false, false
		for _, volume := range vm.Volumes {
			if volume.Kind != "data" && volume.VolumeID != vm.ActiveGenerationID+"-os" {
				continue
			}
			if !paths[volume.Path] || volume.OwnerVmID != vm.VmID {
				return fmt.Errorf("bridge port disk binding differs")
			}
			delete(paths, volume.Path)
			data = data || volume.Kind == "data" && volume.DataProtected
			os = os || volume.VolumeID == vm.ActiveGenerationID+"-os"
		}
		if len(paths) != 0 || !data || !os {
			return fmt.Errorf("bridge port requires the original OS and protected DATA")
		}
		if apply == nil {
			return nil
		}
		if len(attachment.Ports) > 1 {
			candidate, err := bridgeSetDefinition(raw, vm, attachment, *apply)
			if err != nil {
				return err
			}
			// One inactive definition commit. Never attach a partial set of NICs.
			next, err := b.Conn.DomainDefineXMLFlags(candidate, libvirt.DOMAIN_DEFINE_VALIDATE)
			if err != nil {
				return fmt.Errorf("bridge set definition failed; observe the fenced domain")
			}
			defer next.Free()
			uuid, err := next.GetUUIDString()
			if err != nil || uuid != vm.LibvirtUUID {
				return fmt.Errorf("redefined bridge set UUID differs")
			}
			return nil
		}
		if *apply {
			return d.AttachDeviceFlags(attachment.BridgePortXML(), libvirt.DOMAIN_DEVICE_MODIFY_CONFIG)
		}
		return d.DetachDeviceFlags(attachment.BridgePortXML(), libvirt.DOMAIN_DEVICE_MODIFY_CONFIG)
	})
}

// The owner supplies ports, never XML. Preserve the primary and all disk and
// controller definitions byte for byte, including secure device attributes.
func bridgeSetDefinition(raw string, vm domain.VmRecord, a *provisioner.ProjectAttachments, present bool) (string, error) {
	var d struct {
		XMLName    xml.Name `xml:"domain"`
		Name       string   `xml:"name"`
		UUID       string   `xml:"uuid"`
		Interfaces []struct {
			Source struct {
				Network string `xml:"network,attr"`
			} `xml:"source"`
			MAC struct {
				Address string `xml:"address,attr"`
			} `xml:"mac"`
		} `xml:"devices>interface"`
	}
	if a == nil || len(a.Ports) < 2 || a.Validate() != nil || a.VMName != vm.Name || vm.SubnetID == "" || vm.State != domain.VmStopped || !vm.DataProtected ||
		xml.Unmarshal([]byte(raw), &d) != nil || d.Name != vm.Name || d.UUID != vm.LibvirtUUID || d.UUID == "" {
		return "", fmt.Errorf("invalid stopped bridge set identity")
	}
	for _, port := range a.Ports {
		if port.MAC == vm.Mac || port.Network == vm.NetworkName || port.DHCP4 {
			return "", fmt.Errorf("invalid bridge set port")
		}
	}
	if !present {
		primary, err := a.PrimaryXML(vm.Name, raw, false)
		if err != nil {
			return "", err
		}
		return primary, nil
	}
	if len(d.Interfaces) != 1 || d.Interfaces[0].MAC.Address != vm.Mac || d.Interfaces[0].Source.Network != vm.NetworkName ||
		strings.Count(raw, "</devices>") != 1 {
		return "", fmt.Errorf("unexpected devices before bridge set update")
	}
	ports := strings.ReplaceAll(strings.TrimSpace(a.BridgePortXML()), "</interface>\n    <interface", "</interface><interface")
	out := strings.Replace(raw, "</devices>", ports+"</devices>", 1)
	if primary, err := a.PrimaryXML(vm.Name, out, false); err != nil || primary != raw {
		return "", fmt.Errorf("bridge set did not preserve original definition")
	}
	return out, nil
}
