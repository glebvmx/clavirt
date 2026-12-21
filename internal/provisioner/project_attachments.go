package provisioner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
)

// ProjectAttachments binds one project VM to explicitly reserved host bridge
// networks. The VPC port is provisioned and filtered by its existing IPAM/SG.
type ProjectAttachments struct {
	VMName string                  `json:"vm_name"`
	Ports  []ProjectAttachmentPort `json:"ports"`
}

type ProjectAttachmentPort struct {
	Network string `json:"network"`
	UUID    string `json:"network_uuid"`
	Bridge  string `json:"bridge"`
	MAC     string `json:"mac"`
	DHCP4   bool   `json:"dhcp4,omitempty"`
}

// WithPort composes an existing creation pin with one independently pinned
// bridge port without changing the original creation identity or its hash.
func (a *ProjectAttachments) WithPort(name string, port ProjectAttachmentPort) (*ProjectAttachments, error) {
	// The cold bridge-port operation only adds a NIC and does not alter guest
	// networking. DHCP must be configured separately by the guest owner.
	if port.DHCP4 {
		return nil, fmt.Errorf("bridge port cannot configure guest DHCP")
	}
	additional := &ProjectAttachments{VMName: name, Ports: []ProjectAttachmentPort{port}}
	if err := additional.Validate(); err != nil {
		return nil, err
	}
	if a == nil {
		return additional, nil
	}
	if err := a.Validate(); err != nil || a.VMName != name {
		return nil, fmt.Errorf("bridge port and original attachments differ")
	}
	for _, old := range a.Ports {
		if old.Network == port.Network || old.Bridge == port.Bridge || old.MAC == port.MAC || old.UUID == port.UUID {
			return nil, fmt.Errorf("bridge port duplicates an original attachment")
		}
	}
	combined := &ProjectAttachments{VMName: name, Ports: append([]ProjectAttachmentPort(nil), a.Ports...)}
	combined.Ports = append(combined.Ports, port)
	return combined, nil
}

func (a *ProjectAttachments) Validate() error {
	return a.validatePorts(3)
}

// ValidateVM allows the fourth existing auxiliary port in a per-VM profile.
func (a *ProjectAttachments) ValidateVM() error {
	return a.validatePorts(4)
}

func (a *ProjectAttachments) validatePorts(limit int) error {
	if validateSafeID("vm_name", a.VMName) != nil || len(a.Ports) == 0 || len(a.Ports) > limit {
		return fmt.Errorf("project attachments require one VM and between one and %d ports", limit)
	}
	networks := make(map[string]bool)
	bridges := make(map[string]bool)
	macs := make(map[string]bool)
	dhcp4 := false
	for _, p := range a.Ports {
		mac, err := net.ParseMAC(p.MAC)
		if validateSafeID("network", p.Network) != nil || validateSafeID("bridge", p.Bridge) != nil ||
			validateUUID(p.UUID) != nil || err != nil || len(mac) != 6 || mac.String() != p.MAC ||
			mac[0]&3 != 2 || networks[p.Network] || bridges[p.Bridge] || macs[p.MAC] {
			return fmt.Errorf("invalid or duplicate pinned project attachment")
		}
		if p.DHCP4 && dhcp4 {
			return fmt.Errorf("at most one pinned project attachment can use DHCPv4")
		}
		dhcp4 = dhcp4 || p.DHCP4
		networks[p.Network], bridges[p.Bridge], macs[p.MAC] = true, true, true
	}
	return nil
}

func (a *ProjectAttachments) ConfigHash() string {
	data, _ := json.Marshal(a)
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// CheckNetworks verifies both the current and next-boot host network definitions.
// These attachments never create or change a host network.
func (a *ProjectAttachments) CheckNetworks(lookup func(kind, name string) (string, error)) error {
	for _, port := range a.Ports {
		for _, kind := range []string{"network", "network-inactive"} {
			raw, err := lookup(kind, port.Network)
			if err != nil {
				return fmt.Errorf("pinned project attachment network unavailable: %s (%s)", port.Network, kind)
			}
			var n struct {
				XMLName  xml.Name
				Names    []string           `xml:"name"`
				UUIDs    []string           `xml:"uuid"`
				Children []attachedXMLChild `xml:",any"`
			}
			if xml.Unmarshal([]byte(raw), &n) != nil || n.XMLName != (xml.Name{Local: "network"}) ||
				len(n.Names) != 1 || n.Names[0] != port.Network || len(n.UUIDs) != 1 || n.UUIDs[0] != port.UUID ||
				!bridgeNetworkChildren(n.Children, port.Bridge) {
				return fmt.Errorf("pinned project attachment network identity differs: %s (%s)", port.Network, kind)
			}
		}
	}
	return nil
}

func bridgeNetworkChildren(children []attachedXMLChild, bridge string) bool {
	if len(children) != 2 {
		return false
	}
	expected := map[string]xml.Attr{
		"forward": {Name: xml.Name{Local: "mode"}, Value: "bridge"},
		"bridge":  {Name: xml.Name{Local: "name"}, Value: bridge},
	}
	for _, child := range children {
		if attr, ok := expected[child.Name.Local]; !ok || child.Name.Space != "" ||
			len(child.Attrs) != 1 || child.Attrs[0] != attr || strings.TrimSpace(child.Contents) != "" {
			return false
		}
		delete(expected, child.Name.Local)
	}
	return len(expected) == 0
}

// PrimaryXML verifies the exact auxiliary topology and removes only the
// verified auxiliary interface elements from the readback. The original
// primary XML bytes are retained for the existing SG/TAP identity checks.
func (a *ProjectAttachments) PrimaryXML(name, raw string, live bool) (string, error) {
	if a == nil || name != a.VMName {
		return raw, nil
	}
	d := xml.NewDecoder(strings.NewReader(raw))
	var output strings.Builder
	var path []xml.Name
	seen := make(map[string]bool)
	last := 0
	primary := 0
	for {
		offset := int(d.InputOffset())
		event, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("invalid attached VM XML: %w", err)
		}
		switch x := event.(type) {
		case xml.StartElement:
			if len(path) == 2 && path[0] == (xml.Name{Local: "domain"}) && path[1] == (xml.Name{Local: "devices"}) && x.Name == (xml.Name{Local: "interface"}) {
				var iface attachedInterface
				if err := d.DecodeElement(&iface, &x); err != nil {
					return "", fmt.Errorf("invalid attached interface XML: %w", err)
				}
				port, found := a.portForNetwork(iface.attr("source", "network"))
				if !found {
					primary++
					continue
				}
				if seen[port.Network] || !iface.matches(port, live) {
					return "", fmt.Errorf("pinned project attachment differs: %s", port.Network)
				}
				seen[port.Network] = true
				output.WriteString(raw[last:offset])
				last = int(d.InputOffset())
				continue
			}
			path = append(path, x.Name)
		case xml.EndElement:
			path = path[:len(path)-1]
		}
	}
	if primary != 1 || len(seen) != len(a.Ports) {
		return "", fmt.Errorf("attached VM requires one primary and the exact reserved ports")
	}
	output.WriteString(raw[last:])
	return output.String(), nil
}

func (a *ProjectAttachments) portForNetwork(network string) (ProjectAttachmentPort, bool) {
	for _, p := range a.Ports {
		if p.Network == network {
			return p, true
		}
	}
	return ProjectAttachmentPort{}, false
}

type attachedXMLChild struct {
	Name     xml.Name   `xml:"-"`
	Attrs    []xml.Attr `xml:",any,attr"`
	Contents string     `xml:",innerxml"`
}

func (c *attachedXMLChild) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type rawChild attachedXMLChild
	c.Name = start.Name
	return d.DecodeElement((*rawChild)(c), &start)
}

type attachedInterface struct {
	Type     string             `xml:"type,attr"`
	Attrs    []xml.Attr         `xml:",any,attr"`
	Children []attachedXMLChild `xml:",any"`
	Text     string             `xml:",chardata"`
}

func (iface attachedInterface) attr(child, attr string) string {
	for _, item := range iface.Children {
		if item.Name == (xml.Name{Local: child}) {
			for _, value := range item.Attrs {
				if value.Name == (xml.Name{Local: attr}) {
					return value.Value
				}
			}
		}
	}
	return ""
}

func (iface attachedInterface) matches(p ProjectAttachmentPort, live bool) bool {
	if (iface.Type != "network" && !(live && iface.Type == "bridge")) ||
		len(iface.Attrs) != 0 || strings.TrimSpace(iface.Text) != "" {
		return false
	}
	allowed := map[string]bool{
		"source": true, "mac": true, "model": true, "target": true, "driver": true,
		"alias": true, "address": true, "link": true,
	}
	for _, child := range iface.Children {
		if child.Name.Space != "" || !allowed[child.Name.Local] || strings.TrimSpace(child.Contents) != "" {
			return false
		}
		delete(allowed, child.Name.Local)
		seen := make(map[string]bool)
		for _, attr := range child.Attrs {
			if attr.Name.Space != "" || seen[attr.Name.Local] {
				return false
			}
			seen[attr.Name.Local] = true
			switch child.Name.Local {
			case "source":
				if attr.Name.Local != "network" && attr.Name.Local != "bridge" && attr.Name.Local != "portid" {
					return false
				}
			case "mac":
				if attr.Name.Local != "address" {
					return false
				}
			case "model":
				if attr.Name.Local != "type" {
					return false
				}
			}
		}
	}
	bridge := iface.attr("source", "bridge")
	if live {
		target := iface.attr("target", "dev")
		if bridge != p.Bridge || validateUUID(iface.attr("source", "portid")) != nil ||
			len(target) > 15 || validateSafeID("host tap", target) != nil {
			return false
		}
	} else if bridge != "" || iface.attr("source", "portid") != "" {
		return false
	}
	link := iface.attr("link", "state")
	return iface.attr("source", "network") == p.Network && (bridge == "" || bridge == p.Bridge) &&
		iface.attr("mac", "address") == p.MAC && iface.attr("model", "type") == "virtio" &&
		(link == "" || link == "up")
}

func (a *ProjectAttachments) CheckCreate(name, hash, mac string, subnet bool) error {
	if a == nil {
		return nil
	}
	if name != a.VMName || hash != a.ConfigHash() || !subnet {
		return fmt.Errorf("create must use the pinned attached VM identity and a closed subnet port")
	}
	for _, port := range a.Ports {
		if strings.EqualFold(mac, port.MAC) {
			return fmt.Errorf("primary MAC duplicates a reserved project attachment")
		}
	}
	return nil
}

// CheckJournalVM refuses to reinterpret an existing VM under a different pin.
func (a *ProjectAttachments) CheckJournalVM(vm domain.VmRecord) error {
	if a == nil {
		return nil
	}
	for _, generation := range vm.Generations {
		if generation.GenerationID == vm.ActiveGenerationID && generation.Active {
			return a.CheckCreate(vm.Name, generation.ConfigHash, vm.Mac, vm.SubnetID != "")
		}
	}
	return fmt.Errorf("active generation has no original project attachment identity")
}

func (a *ProjectAttachments) domainInterfaces(name string) string {
	if a == nil || name != a.VMName {
		return ""
	}
	var result strings.Builder
	for _, port := range a.Ports {
		fmt.Fprintf(&result, `
    <interface type='network'>
      <source network='%s'/>
      <mac address='%s'/>
      <model type='virtio'/>
    </interface>`, xmlAttr(port.Network), xmlAttr(port.MAC))
	}
	return result.String()
}

func (a *ProjectAttachments) seedNetworking(name string) string {
	if a == nil || name != a.VMName {
		return ""
	}
	var result strings.Builder
	for i, port := range a.Ports {
		fmt.Fprintf(&result, "  attachment%d:\n    match:\n      macaddress: %s\n    dhcp4: %t\n    dhcp6: false\n    accept-ra: false\n    link-local: []\n    optional: true\n",
			i+1, yamlDoubleQuoted(port.MAC), port.DHCP4)
		if port.DHCP4 {
			result.WriteString("    dhcp-identifier: mac\n")
		}
	}
	return result.String()
}

// BridgePortXML renders the single pinned port for a cold native update.
func (a *ProjectAttachments) BridgePortXML() string {
	return a.domainInterfaces(a.VMName)
}

func (p *LibvirtDisposable) attachmentsForVM(name string) *ProjectAttachments {
	if p.VMAttachments != nil {
		return p.VMAttachments[name]
	}
	return p.Attachments
}
