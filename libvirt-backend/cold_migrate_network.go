//go:build cgo && libvirt

package libvirtbackend

import (
	"encoding/xml"
	"fmt"

	"github.com/glebvmx/clavirt/internal/executor"
	"libvirt.org/go/libvirt"
)

func migrationActiveNetworkXML(network *libvirt.Network) (string, bool, error) {
	active, err := network.IsActive()
	if err != nil {
		return "", false, fmt.Errorf("migration network state unknown")
	}
	persistent, err := network.IsPersistent()
	if err != nil {
		return "", false, fmt.Errorf("migration network persistence unknown")
	}
	if !active || !persistent {
		return "", false, nil
	}
	text, err := network.GetXMLDesc(0)
	if err != nil {
		return "", false, fmt.Errorf("migration network definition unavailable")
	}
	return text, true, nil
}

// Read-only metadata, never a kernel-bridge existence assumption.
func (b *Backend) ColdMigrateNetworkXML(kind, source string) (string, error) {
	if source == "" {
		return "", fmt.Errorf("missing migration network source")
	}
	if kind == "network" {
		network, err := b.Conn.LookupNetworkByName(source)
		if err != nil {
			return "", fmt.Errorf("migration network lookup unavailable")
		}
		defer network.Free()
		text, active, err := migrationActiveNetworkXML(network)
		if err != nil {
			return "", err
		}
		if !active {
			return "", fmt.Errorf("migration network must be active and persistent")
		}
		return text, nil
	}
	if kind != "bridge" {
		return "", fmt.Errorf("unsupported migration network source")
	}
	networks, err := b.Conn.ListAllNetworks(0)
	if err != nil {
		return "", fmt.Errorf("migration bridge network metadata unavailable")
	}
	defer func() {
		for i := range networks {
			_ = networks[i].Free()
		}
	}()
	var found string
	for i := range networks {
		text, active, err := migrationActiveNetworkXML(&networks[i])
		if err != nil {
			return "", err
		}
		if !active {
			continue
		}
		var spec struct {
			Bridge struct {
				Name string `xml:"name,attr"`
			} `xml:"bridge"`
		}
		if xml.Unmarshal([]byte(text), &spec) != nil {
			return "", fmt.Errorf("invalid migration bridge metadata")
		}
		if spec.Bridge.Name != source {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("ambiguous migration bridge network")
		}
		found = text
	}
	if found == "" {
		return "", fmt.Errorf("unmanaged host bridge unsupported for migration")
	}
	return found, nil
}

func (n *coldDefinitionNode) CheckNetworks(facts []executor.ColdMigrateNetworkFact) error {
	return executor.CheckColdMigrateNetworks(facts, n.peer.ColdMigrateNetworkXML)
}
func (n *coldUploadNode) CheckNetworks(facts []executor.ColdMigrateNetworkFact) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.node.CheckNetworks(facts)
}
