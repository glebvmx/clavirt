//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"libvirt.org/go/libvirt"
)

const backupPortAlias = "ua-clavirt-backup-file-port"
const backupPortXML = `<channel type="unix"><target type="virtio" name="` + domain.BackupFilePort +
	`"/><alias name="` + backupPortAlias + `"/></channel>`

func backupPortPresent(raw string) (bool, error) {
	var definition struct {
		XMLName  xml.Name `xml:"domain"`
		Channels []struct {
			Type  string `xml:"type,attr"`
			Alias struct {
				Name string `xml:"name,attr"`
			} `xml:"alias"`
			Source []struct {
				Mode string `xml:"mode,attr"`
				Path string `xml:"path,attr"`
			} `xml:"source"`
			Target struct {
				Name string `xml:"name,attr"`
				Type string `xml:"type,attr"`
			} `xml:"target"`
		} `xml:"devices>channel"`
	}
	if err := xml.Unmarshal([]byte(raw), &definition); err != nil {
		return false, err
	}
	found := false
	for _, channel := range definition.Channels {
		if channel.Target.Name != domain.BackupFilePort {
			continue
		}
		if found || channel.Type != "unix" || channel.Target.Type != "virtio" ||
			channel.Alias.Name != backupPortAlias || len(channel.Source) > 1 {
			return false, fmt.Errorf("unexpected backup file port definition")
		}
		if len(channel.Source) == 1 {
			source := channel.Source[0]
			path := source.Path
			if source.Mode != "bind" || (path != "" && (filepath.Clean(path) != path ||
				(!strings.HasPrefix(path, "/run/libvirt/qemu/channel/") && !strings.HasPrefix(path, "/var/lib/libvirt/qemu/channel/")) ||
				filepath.Base(path) != domain.BackupFilePort)) {
				return false, fmt.Errorf("backup file port does not use a libvirt Unix socket")
			}
		}
		found = true
	}
	return found, nil
}

func readBackupPort(d *libvirt.Domain) (domain.BackupPortState, error) {
	var state domain.BackupPortState
	liveXML, err := d.GetXMLDesc(0)
	if err != nil {
		return state, err
	}
	configXML, err := d.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	if err != nil {
		return state, err
	}
	state.Live, err = backupPortPresent(liveXML)
	if err != nil {
		return state, err
	}
	state.Persistent, err = backupPortPresent(configXML)
	return state, err
}

func (b *Backend) BackupFilePort(vm domain.VmRecord, present *bool) (domain.BackupPortState, error) {
	var state domain.BackupPortState
	err := b.withUUIDDomain(host.MutateHandle{UUID: vm.LibvirtUUID}, func(d *libvirt.Domain) error {
		name, err := d.GetName()
		if err != nil || name != vm.Name || (vm.LibvirtName != "" && name != vm.LibvirtName) {
			return fmt.Errorf("backup file port VM identity differs")
		}
		runtime, _, err := d.GetState()
		if err != nil || runtime != libvirt.DOMAIN_RUNNING {
			return fmt.Errorf("backup file port requires a running VM")
		}
		persistent, err := d.IsPersistent()
		if err != nil || !persistent {
			return fmt.Errorf("backup file port requires a persistent VM")
		}
		state, err = readBackupPort(d)
		if err != nil || present == nil || state.Matches(*present) {
			return err
		}
		var flags libvirt.DomainDeviceModifyFlags
		if state.Live != *present {
			flags |= libvirt.DOMAIN_DEVICE_MODIFY_LIVE
		}
		if state.Persistent != *present {
			flags |= libvirt.DOMAIN_DEVICE_MODIFY_CONFIG
		}
		if *present {
			err = d.AttachDeviceFlags(backupPortXML, flags)
		} else {
			err = d.DetachDeviceAlias(backupPortAlias, flags)
		}
		if err != nil {
			return err
		}
		// Alias detach is asynchronous for the live QEMU device.
		deadline := time.Now().Add(2 * time.Second)
		for {
			state, err = readBackupPort(d)
			if err != nil || state.Matches(*present) || *present || !time.Now().Before(deadline) {
				return err
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	return state, err
}
