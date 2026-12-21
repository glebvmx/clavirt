//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

//go:embed project_managed_postgresql_guest.py
var managedPostgreSQLGuestProgram string

func (n *ProjectNetworkRuntime) PrepareManagedPostgreSQLGuestData(ctx context.Context, member store.ManagedPostgreSQLDataMember) error {
	if err := n.checkManagedPostgreSQLGuest(ctx, member); err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]any{
		"mode": "prepare-data", "filesystem_uuid": member.FilesystemUUID, "data_size_gib": member.SizeGiB,
	})
	if err != nil {
		return err
	}
	reply, err := n.runProjectPostgreSQLGuestProgram(ctx, member.VM.LibvirtUUID, managedPostgreSQLGuestProgram, payload, 40*time.Second, true)
	var proof struct {
		Status         string `json:"status"`
		FilesystemUUID string `json:"filesystem_uuid"`
	}
	if err != nil || json.Unmarshal(reply, &proof) != nil || proof.Status != "mounted" || proof.FilesystemUUID != member.FilesystemUUID {
		return fmt.Errorf("managed PostgreSQL DATA mount unconfirmed")
	}
	return nil
}

func (n *ProjectNetworkRuntime) ConfigureManagedPostgreSQLGuest(ctx context.Context, member store.ManagedPostgreSQLDataMember,
	config executor.ProjectManagedPostgreSQLGuestConfig) (string, error) {
	role := "primary"
	if config.Mode == "prepare-standby" {
		role = "standby"
	} else if config.Mode != "prepare-primary" {
		return "", fmt.Errorf("unsupported managed PostgreSQL guest phase")
	}
	if config.FilesystemUUID != member.FilesystemUUID || config.SizeGiB != member.SizeGiB || config.MemberIP != member.VM.IP {
		return "", fmt.Errorf("managed PostgreSQL guest setup differs from member reservation")
	}
	if err := n.checkManagedPostgreSQLGuest(ctx, member); err != nil {
		return "", err
	}
	payload, err := json.Marshal(config)
	if err != nil || len(payload) > 8192 {
		return "", fmt.Errorf("managed PostgreSQL guest configuration unavailable or oversized")
	}
	// Standby initialization can use 90 s to seed DATA and 30 s to verify it.
	reply, err := n.runProjectPostgreSQLGuestProgram(ctx, member.VM.LibvirtUUID, managedPostgreSQLGuestProgram, payload, 3*time.Minute, true)
	var proof struct {
		Status           string `json:"status"`
		Role             string `json:"role"`
		SystemIdentifier string `json:"system_identifier"`
	}
	if err != nil || json.Unmarshal(reply, &proof) != nil || proof.Status != "ready" || proof.Role != role || proof.SystemIdentifier == "" {
		return "", fmt.Errorf("managed PostgreSQL guest readiness unconfirmed")
	}
	return proof.SystemIdentifier, nil
}

func (n *ProjectNetworkRuntime) checkManagedPostgreSQLGuest(ctx context.Context, member store.ManagedPostgreSQLDataMember) error {
	if n.lease == nil || !n.postgresql {
		return fmt.Errorf("managed PostgreSQL requires the project network writer")
	}
	vm := member.VM
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	subnet := projectSubnetByID(networks, vm.SubnetID)
	port, err := n.projectPort(ctx, vm, subnet)
	if err != nil || port.link.Binding.LinkDown {
		return fmt.Errorf("managed PostgreSQL member port is unconfirmed")
	}
	return n.checkManagedPostgreSQLDataDisk(member)
}

func (n *ProjectNetworkRuntime) checkManagedPostgreSQLDataDisk(member store.ManagedPostgreSQLDataMember) error {
	file := member.Volume.Path
	real, err := filepath.EvalSymlinks(file)
	if err != nil || file != real || !filepath.IsAbs(file) {
		return fmt.Errorf("managed PostgreSQL DATA path differs from original volume")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("managed PostgreSQL DATA file unavailable")
	}
	guest, err := n.backend.Conn.LookupDomainByUUIDString(member.VM.LibvirtUUID)
	if err != nil {
		return err
	}
	defer guest.Free()
	for _, flags := range []libvirt.DomainXMLFlags{0, libvirt.DOMAIN_XML_INACTIVE} {
		raw, err := guest.GetXMLDesc(flags)
		if err != nil {
			return err
		}
		if !managedPostgreSQLDataDiskMatches(raw, file) {
			return fmt.Errorf("managed PostgreSQL DATA device differs from its original definition")
		}
	}
	return nil
}

func managedPostgreSQLDataDiskMatches(raw, path string) bool {
	root, err := parseCopyNetworkXML(raw)
	if err != nil || root.XMLName.Local != "domain" {
		return false
	}
	devices, err := root.one("devices")
	if err != nil {
		return false
	}
	seen := 0
	for _, disk := range devices.all("disk") {
		for _, target := range disk.all("target") {
			if target.attr("dev") != "vdb" {
				continue
			}
			seen++
			source, err := disk.one("source")
			if err != nil || disk.attr("device") != "disk" || disk.attr("type") != "file" || target.attr("bus") != "virtio" || source.attr("file") != path {
				return false
			}
			for _, backing := range disk.all("backingStore") {
				if len(backing.all("source")) > 0 || len(backing.all("backingStore")) > 0 {
					return false
				}
			}
		}
	}
	return seen == 1
}
