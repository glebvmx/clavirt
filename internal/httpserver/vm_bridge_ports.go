package httpserver

import (
	"fmt"
	"strings"

	"github.com/glebvmx/clavirt/internal/provisioner"
)

// VMBridgePorts add one reversible port per VM without changing its creation pin.
// Keep the existing standalone bridge_port (including its wire hash) independent.
func (p *ProjectProfile) bridgeFor(id string) *ProjectBridgePort {
	if p.BridgePort != nil && p.BridgePort.VMID == id {
		return p.BridgePort
	}
	return p.VMBridgePorts[id]
}

func (p *ProjectProfile) validVMBridgePorts() bool {
	if p.VMBridgePorts == nil {
		return true
	}
	if len(p.VMBridgePorts) == 0 || len(p.VMBridgePorts) > len(p.VMAttachments) || p.Policy.NetworkMode != "shared_lan" || p.Attachments != nil {
		return false
	}
	names, uuids := map[string]bool{}, map[string]bool{}
	var reserved []provisioner.ProjectAttachmentPort
	if b := p.BridgePort; b != nil {
		if !b.IsSet() || p.VMBridgePorts[b.VMID] != nil {
			return false
		}
		names[b.VMName], uuids[b.UUID] = true, true
		reserved = append(reserved, b.Ports...)
	}
	for _, pin := range p.VMAttachments {
		if pin == nil {
			return false
		}
		reserved = append(reserved, pin.Ports...)
	}
	for id, b := range p.VMBridgePorts {
		if b == nil || b.VMID != id || !projectResourceID(id) || !strings.HasPrefix(id, "vm-") ||
			!bridgeVMUUID.MatchString(b.UUID) || names[b.VMName] || uuids[b.UUID] ||
			b.Port != (provisioner.ProjectAttachmentPort{}) || len(b.Ports) != 1 || b.Operator == "" {
			return false
		}
		names[b.VMName], uuids[b.UUID] = true, true
		operator := false
		for _, v := range p.Principals {
			if v.Actor == b.Operator && v.Role == "operator" {
				operator = true
			}
		}
		base := p.VMAttachments[b.VMName]
		if !operator || base == nil {
			return false
		}
		port := b.Ports[0]
		combined, err := base.WithPort(b.VMName, port)
		if err != nil || combined.ValidateVM() != nil {
			return false
		}
		for _, mac := range p.Policy.LANAddresses {
			if strings.EqualFold(mac, port.MAC) {
				return false
			}
		}
		for _, old := range reserved {
			if old.MAC == port.MAC || ((old.Network == port.Network || old.Bridge == port.Bridge || old.UUID == port.UUID) &&
				(old.Network != port.Network || old.Bridge != port.Bridge || old.UUID != port.UUID)) {
				return false
			}
		}
		reserved = append(reserved, port)
	}
	return true
}

// VMNetworkAttachments returns the journalled topology, never a new seed/hash.
func (p *ProjectProfile) VMNetworkAttachments(name string) (*provisioner.ProjectAttachments, error) {
	base := p.VMAttachments[name]
	for _, b := range p.VMBridgePorts {
		if name != b.VMName {
			continue
		}
		if base == nil || p.VMBridgePortState == nil {
			return nil, fmt.Errorf("missing VM bridge port binding")
		}
		hash, err := p.VMBridgePortState(b)
		if err != nil || (hash != "" && hash != b.Hash()) {
			return nil, fmt.Errorf("VM bridge port journal binding differs")
		}
		if hash != "" {
			return base.WithPort(name, b.Ports[0])
		}
		break
	}
	return base, nil
}
