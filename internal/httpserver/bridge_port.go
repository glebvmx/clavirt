package httpserver

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/provisioner"
)

type ProjectBridgePort struct {
	VMID     string                              `json:"vm_id"`
	UUID     string                              `json:"vm_uuid"`
	VMName   string                              `json:"vm_name"`
	Port     provisioner.ProjectAttachmentPort   `json:"port,omitzero"`
	Ports    []provisioner.ProjectAttachmentPort `json:"ports,omitempty"`
	Operator string                              `json:"operator,omitempty"`
}

// CheckPrimary refuses aliases of the actual VPC/primary port before the
// executor changes native XML. The pinned policy's legacy network name is
// not necessarily the VM's journalled managed subnet.
func (b *ProjectBridgePort) CheckPrimary(vm domain.VmRecord, primaryXML string) error {
	if b.IsSet() {
		if vm.SubnetID == "" {
			return fmt.Errorf("bridge set requires a managed subnet")
		}
		for _, port := range b.Ports {
			if err := (&ProjectBridgePort{Port: port}).CheckPrimary(vm, primaryXML); err != nil {
				return err
			}
		}
		return nil
	}
	if vm.NetworkName == "" || vm.Mac == "" || b.Port.Network == vm.NetworkName || strings.EqualFold(b.Port.MAC, vm.Mac) {
		return fmt.Errorf("bridge port collides with primary network or MAC")
	}
	var n struct {
		XMLName xml.Name
		Names   []string `xml:"name"`
		UUIDs   []string `xml:"uuid"`
		Bridges []struct {
			Name string `xml:"name,attr"`
		} `xml:"bridge"`
	}
	if xml.Unmarshal([]byte(primaryXML), &n) != nil || n.XMLName != (xml.Name{Local: "network"}) ||
		len(n.Names) != 1 || n.Names[0] != vm.NetworkName || len(n.UUIDs) != 1 || n.UUIDs[0] == "" ||
		len(n.Bridges) != 1 || n.Bridges[0].Name == "" || strings.EqualFold(n.UUIDs[0], b.Port.UUID) || n.Bridges[0].Name == b.Port.Bridge {
		return fmt.Errorf("bridge port collides with or cannot verify primary network identity")
	}
	return nil
}

func (b *ProjectBridgePort) IsSet() bool { return b != nil && b.Ports != nil }

func (b *ProjectBridgePort) authorized(actor, role string) bool {
	if b == nil {
		return false
	}
	if b.IsSet() {
		return role == "operator" && b.Operator != "" && b.Operator == actor
	}
	return role == "owner"
}

func (b *ProjectBridgePort) validRequest(body map[string]any) bool {
	if b.IsSet() {
		if body["profile_sha256"] != b.Hash() {
			return false
		}
		rest := make(map[string]any, len(body))
		for k, v := range body {
			if k != "profile_sha256" {
				rest[k] = v
			}
		}
		return validBridgePortRequest(rest)
	}
	return validBridgePortRequest(body)
}

func (b *ProjectBridgePort) Attachment() *provisioner.ProjectAttachments {
	if b.IsSet() {
		return &provisioner.ProjectAttachments{VMName: b.VMName, Ports: b.Ports}
	}
	return &provisioner.ProjectAttachments{VMName: b.VMName, Ports: []provisioner.ProjectAttachmentPort{b.Port}}
}

func (b *ProjectBridgePort) Hash() string {
	data, _ := json.Marshal(b)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

var bridgeVMUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (p *ProjectProfile) validBridgePortProfile() bool {
	b := p.BridgePort
	if b == nil {
		return true
	}
	prefix := "p-" + p.Policy.ID + "--"
	if b.IsSet() {
		if b.Port != (provisioner.ProjectAttachmentPort{}) || len(b.Ports) < 2 || b.Attachment().Validate() != nil || p.Policy.NetworkMode != "shared_lan" ||
			p.Attachments != nil || len(p.VMAttachments) == 0 || p.VMAttachments[b.VMName] != nil || !projectResourceID(b.VMID) || !strings.HasPrefix(b.VMID, "vm-") ||
			len(b.VMName) > 63 || !strings.HasPrefix(b.VMName, prefix) || !projectName.MatchString(strings.TrimPrefix(b.VMName, prefix)) ||
			!bridgeVMUUID.MatchString(b.UUID) || b.Operator == "" {
			return false
		}
		operator := false
		for _, principal := range p.Principals {
			if principal.Actor == b.Operator && principal.Role == "operator" {
				operator = true
			}
		}
		if !operator {
			return false
		}
		found := false
		uuids := map[string]bool{}
		for _, port := range b.Ports {
			if port.DHCP4 || uuids[port.UUID] {
				return false
			}
			uuids[port.UUID] = true
			if port.Network == p.Policy.Network {
				if port.UUID != p.Policy.NetworkUUID {
					return false
				}
				found = true
			}
			for _, mac := range p.Policy.LANAddresses {
				if strings.EqualFold(mac, port.MAC) {
					return false
				}
			}
			for _, pin := range p.VMAttachments {
				if pin == nil {
					return false
				}
				for _, reserved := range pin.Ports {
					if reserved.MAC == port.MAC {
						return false
					}
					if (reserved.UUID == port.UUID || reserved.Bridge == port.Bridge || reserved.Network == port.Network) &&
						(reserved.UUID != port.UUID || reserved.Bridge != port.Bridge || reserved.Network != port.Network) {
						return false
					}
				}
			}
		}
		return found
	}
	if b.Operator != "" {
		return false
	}
	_, err := p.Attachments.WithPort(b.VMName, b.Port)
	return err == nil && p.Policy.MaxVMs == 1 && p.Policy.NetworkMode == "" &&
		p.ManagedPostgreSQL == nil && projectResourceID(b.VMID) && strings.HasPrefix(b.VMID, "vm-") &&
		strings.HasPrefix(b.VMName, prefix) && projectName.MatchString(strings.TrimPrefix(b.VMName, prefix)) &&
		bridgeVMUUID.MatchString(b.UUID) && b.Port.Network != p.Policy.Network && b.Attachment().Validate() == nil
}

// NetworkAttachments selects the exact journalled topology without changing
// the creation pin used by the VPC, generation and DATA contracts.
func (p *ProjectProfile) NetworkAttachments() (*provisioner.ProjectAttachments, error) {
	if p.BridgePort == nil {
		return p.Attachments, nil
	}
	if p.BridgePortState == nil {
		return nil, fmt.Errorf("pinned bridge port journal binding unavailable")
	}
	hash, err := p.BridgePortState()
	if err != nil || (hash != "" && hash != p.BridgePort.Hash()) {
		return nil, fmt.Errorf("pinned bridge port journal binding differs")
	}
	if hash == "" {
		return p.Attachments, nil
	}
	return p.activeBridgeView()
}

func validBridgePortRequest(body map[string]any) bool {
	token, tok := body["client_token"].(string)
	_, hasPresent := body["present"].(bool)
	version, hasVersion := body["expected_version"].(float64)
	if !tok || strings.TrimSpace(token) == "" || len(token) > 256 || !hasPresent || !hasVersion ||
		version < 1 || version >= 1<<53 || version != float64(int(version)) || len(body) < 3 || len(body) > 4 {
		return false
	}
	if len(body) == 4 {
		return body["reconcile"] == "observe"
	}
	return true
}

func (p *ProjectProfile) activeBridgeView() (*provisioner.ProjectAttachments, error) {
	if p.BridgePort.IsSet() {
		return p.BridgePort.Attachment(), nil
	}
	return p.Attachments.WithPort(p.BridgePort.VMName, p.BridgePort.Port)
}
