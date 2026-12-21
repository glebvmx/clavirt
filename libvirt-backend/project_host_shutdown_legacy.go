//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"os"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

// NewLegacyHostShutdownProofs binds the existing project network authority and
// local host identity without creating a VPC or changing the network.
func NewLegacyHostShutdownProofs(b *Backend, journal *store.Store, profile store.ProjectPolicy, nodeID string, checkNetwork func() error, attachments func() (*provisioner.ProjectAttachments, error)) (*ProjectNetworkRuntime, error) {
	if b == nil || b.Conn == nil || journal == nil || !journal.ProjectScoped() || journal.Path() != profile.JournalPath() || nodeID == "" || checkNetwork == nil || attachments == nil {
		return nil, fmt.Errorf("local legacy project owner and network authority required")
	}
	uri, err := b.Conn.GetURI()
	if err != nil || uri != "qemu:///system" {
		return nil, fmt.Errorf("legacy host shutdown requires local libvirt")
	}
	hostID, err := b.HostUUID()
	if err != nil || hostID != profile.HostUUID {
		return nil, fmt.Errorf("legacy host shutdown host UUID differs")
	}
	namespace, err := sgNamespace()
	if err != nil {
		return nil, err
	}
	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil || strings.TrimSpace(string(machineID)) == "" {
		return nil, fmt.Errorf("legacy host shutdown machine identity unavailable")
	}
	source := &nativeSGPortSource{backend: b, machineID: strings.TrimSpace(string(machineID)), hostUUID: hostID, namespace: namespace}
	return &ProjectNetworkRuntime{backend: b, journal: journal, profile: profile,
		reader:             sgPortReader{nodeID: nodeID, hostUUID: hostID, source: source},
		legacyNetworkCheck: checkNetwork, attachmentView: attachments}, nil
}

// ConfigureLegacyHostShutdown lets the same owner prove legacy VMs alongside
// managed subnet VMs using the existing project network authority.
func (n *ProjectNetworkRuntime) ConfigureLegacyHostShutdown(checkNetwork func() error, attachments func() (*provisioner.ProjectAttachments, error)) error {
	if n == nil || checkNetwork == nil || attachments == nil {
		return fmt.Errorf("legacy host shutdown network authority unavailable")
	}
	n.legacyNetworkCheck = checkNetwork
	// The legacy view only describes the single-VM attachment contract.
	// A multi-VM profile selects its port pins by name instead.
	if n.attachmentView == nil && n.vmAttachments == nil {
		n.attachmentView = attachments
	}
	return nil
}

// legacyHostShutdownPort uses the existing strict domain/port validator after
// the project attachment contract has verified any authorised extra ports.
func legacyHostShutdownPort(vm domain.VmRecord, raw string, live bool) (string, error) {
	tap, _, _, err := sgPortXML(raw, vm, live)
	if err != nil {
		return "", err
	}
	var doc struct {
		Interfaces []struct {
			Type   string `xml:"type,attr"`
			Source struct {
				Network string `xml:"network,attr"`
				Bridge  string `xml:"bridge,attr"`
				Dev     string `xml:"dev,attr"`
			} `xml:"source"`
		} `xml:"devices>interface"`
	}
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Interfaces) != 1 {
		return "", fmt.Errorf("legacy host shutdown primary interface unavailable")
	}
	iface := doc.Interfaces[0]
	if vm.NetworkName == "" || iface.Source.Network != vm.NetworkName || iface.Source.Dev != "" ||
		(!live && (iface.Type != "network" || iface.Source.Bridge != "")) ||
		(live && iface.Source.Bridge == "") {
		return "", fmt.Errorf("legacy host shutdown primary network differs")
	}
	return tap, nil
}
