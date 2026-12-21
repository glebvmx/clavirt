//go:build cgo && libvirt

package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/host"
	"libvirt.org/go/libvirt"
)

// A fresh, verified TLS connection is retained for the whole power operation.
// The executor checks this identity against both config and its durable binding.
func AcquireColdMigratePowerNode(d executor.ColdMigrateDestination) (executor.PowerNode, error) {
	var node executor.PowerNode
	if err := d.CheckPKI(); err != nil {
		return node, err
	}
	peer, err := Open(d.URI())
	if err != nil {
		return node, err
	}
	valid := false
	defer func() {
		if !valid {
			_ = peer.Close()
		}
	}()
	secure, err := peer.Conn.IsSecure()
	if err != nil || !secure {
		return node, fmt.Errorf("power connection is not secure")
	}
	encrypted, err := peer.Conn.IsEncrypted()
	if err != nil || !encrypted {
		return node, fmt.Errorf("power connection is not encrypted")
	}
	id, err := peer.HostUUID()
	if err != nil {
		return node, err
	}
	adapter := host.NewAdapter(peer)
	adapter.WaitTimeout = 120 * time.Second
	node = executor.PowerNode{NodeID: d.ID, HostUUID: id, Runtime: adapter, Release: func() { _ = peer.Close() }}
	valid = true
	return node, nil
}

func (b *Backend) HostUUID() (string, error) {
	text, err := b.Conn.GetCapabilities()
	if err != nil {
		return "", err
	}
	var caps struct {
		Host struct {
			UUID string `xml:"uuid"`
		} `xml:"host"`
	}
	if err = xml.Unmarshal([]byte(text), &caps); err != nil {
		return "", err
	}
	return executor.ParseAllowHostMutateUUID(strings.TrimSpace(caps.Host.UUID))
}

// ObserveColdMigrateDestination never falls back to the local connection. It
// refreshes only the configured directory pool's metadata; no VM/data mutations.
// Data transfer and define-off are deliberately not wired by this read-only view.
func ObserveColdMigrateDestination(d executor.ColdMigrateDestination, vm domain.VmRecord, networks []executor.ColdMigrateNetworkFact, domainXML string) (executor.ColdMigrateDestinationObservation, error) {
	var obs executor.ColdMigrateDestinationObservation
	if err := d.CheckPKI(); err != nil {
		return obs, err
	}
	peer, err := Open(d.URI())
	if err != nil {
		return obs, err
	}
	defer peer.Close()
	secure, err := peer.Conn.IsSecure()
	if err != nil || !secure {
		return obs, fmt.Errorf("destination connection is not secure")
	}
	encrypted, err := peer.Conn.IsEncrypted()
	if err != nil || !encrypted {
		return obs, fmt.Errorf("destination connection is not encrypted")
	}
	obs.HostUUID, err = peer.HostUUID()
	if err != nil || obs.HostUUID != d.HostUUID {
		return obs, err // identity checked by the composition before accepting facts
	}
	if err = executor.CheckColdMigrateNetworks(networks, peer.ColdMigrateNetworkXML); err != nil {
		return obs, err
	}
	if err = peer.checkMigrationRuntime(domainXML); err != nil {
		return obs, err
	}
	byUUID, err := peer.LookupByUUID(vm.LibvirtUUID)
	if err != nil {
		return obs, err
	}
	byName, err := peer.Lookup(executor.ColdMigrateDomainName(vm))
	if err != nil {
		return obs, err
	}
	obs.IdentityCollision = byUUID.Present || byName.Present
	pool, err := peer.Conn.LookupStoragePoolByName(d.StoragePool)
	if err != nil {
		return obs, err
	}
	defer pool.Free()
	text, err := pool.GetXMLDesc(0)
	if err != nil {
		return obs, err
	}
	var spec struct {
		Type   string `xml:"type,attr"`
		Target struct {
			Path string `xml:"path"`
		} `xml:"target"`
	}
	if err = xml.Unmarshal([]byte(text), &spec); err != nil || spec.Type != "dir" || strings.TrimSpace(spec.Target.Path) != d.StorageRoot {
		return obs, fmt.Errorf("destination pool does not match configured directory root")
	}
	if err = pool.Refresh(0); err != nil {
		return obs, err
	}
	info, err := pool.GetInfo()
	if err != nil {
		return obs, err
	}
	if info.State != libvirt.STORAGE_POOL_RUNNING {
		return obs, fmt.Errorf("destination storage pool is not running")
	}
	obs.AvailableBytes = info.Available
	volumes, err := pool.ListStorageVolumes()
	if err != nil {
		return obs, err
	}
	prefix := executor.ColdMigrateObjectPrefix(vm.VmID)
	for _, name := range volumes {
		if strings.HasPrefix(name, prefix) {
			obs.IdentityCollision = true
		}
	}
	return obs, nil
}
