package provisioner

import (
	"encoding/xml"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Hardware is the replace-generation fields taken from live domain XML.
type Hardware struct {
	NetworkName string
	MemoryMB    int
	VCPUs       int
}

type domainHardwareXML struct {
	XMLName xml.Name `xml:"domain"`
	Memory  struct {
		Unit  string `xml:"unit,attr"`
		Value int    `xml:",chardata"`
	} `xml:"memory"`
	VCPU struct {
		Value int `xml:",chardata"`
	} `xml:"vcpu"`
	Devices struct {
		Interfaces []struct {
			Type   string `xml:"type,attr"`
			Source struct {
				Network string `xml:"network,attr"`
				Bridge  string `xml:"bridge,attr"`
				Dev     string `xml:"dev,attr"`
			} `xml:"source"`
		} `xml:"interface"`
	} `xml:"devices"`
}

func ParseDomainHardware(raw string) (Hardware, error) {
	var doc domainHardwareXML
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil {
		return Hardware{}, &policy.Error{
			Code: domain.CodeUnknownState, Message: "replace cannot parse domain XML",
			Details: map[string]any{"err": err.Error()},
		}
	}
	ifaces := doc.Devices.Interfaces
	if len(ifaces) != 1 {
		types := make([]string, 0, len(ifaces))
		for _, iface := range ifaces {
			t := strings.TrimSpace(iface.Type)
			if t == "" {
				t = "missing"
			}
			types = append(types, t)
		}
		return Hardware{}, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "replace requires exactly one interface in live XML",
			Details: map[string]any{"count": len(ifaces), "types": types},
		}
	}
	iface := ifaces[0]
	if strings.TrimSpace(iface.Type) != "network" {
		return Hardware{}, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "replace supports only interface type=network",
			Details: map[string]any{"type": iface.Type},
		}
	}
	net := strings.TrimSpace(iface.Source.Network)
	if net == "" {
		return Hardware{}, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "replace requires source network= on type=network interface",
			Details: map[string]any{
				"network": iface.Source.Network, "bridge": iface.Source.Bridge, "dev": iface.Source.Dev,
			},
		}
	}
	// Live libvirt XMLDesc for type=network fills source/@bridge (and portid)
	// with the resolved backend (e.g. virbr0). That is not a bridge NIC.
	if strings.TrimSpace(iface.Source.Dev) != "" {
		return Hardware{}, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "replace does not support source dev= on type=network",
			Details: map[string]any{"dev": iface.Source.Dev, "network": net},
		}
	}
	memMB, err := memoryToMB(doc.Memory.Unit, doc.Memory.Value)
	if err != nil {
		return Hardware{}, err
	}
	if doc.VCPU.Value <= 0 {
		return Hardware{}, &policy.Error{
			Code: domain.CodeUnknownState, Message: "replace requires vcpu in live XML",
		}
	}
	return Hardware{NetworkName: net, MemoryMB: memMB, VCPUs: doc.VCPU.Value}, nil
}

func memoryToMB(unit string, value int) (int, error) {
	if value <= 0 {
		return 0, &policy.Error{
			Code: domain.CodeUnknownState, Message: "replace requires memory in live XML",
		}
	}
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "kib", "ki":
		if value%1024 != 0 {
			return 0, &policy.Error{
				Code: domain.CodeUnknownState, Message: "replace memory KiB is not a whole MiB",
				Details: map[string]any{"kib": value},
			}
		}
		return value / 1024, nil
	case "mib", "mi", "mb":
		return value, nil
	case "gib", "gi", "gb":
		return value * 1024, nil
	case "b", "bytes":
		if value%(1024*1024) != 0 {
			return 0, &policy.Error{
				Code: domain.CodeUnknownState, Message: "replace memory bytes is not a whole MiB",
				Details: map[string]any{"bytes": value},
			}
		}
		return value / (1024 * 1024), nil
	default:
		return 0, &policy.Error{
			Code: domain.CodeUnknownState, Message: "replace unknown memory unit in live XML",
			Details: map[string]any{"unit": unit, "value": value},
		}
	}
}

func RequireReplaceHardware(spec Spec) error {
	if spec.NetworkName == "" || spec.MemoryMB <= 0 || spec.VCPUs <= 0 {
		return &policy.Error{
			Code:    domain.CodeUsage,
			Message: "replace requires network_name, memory_mb, vcpus from live XML or VM config",
			Details: map[string]any{
				"network_name": spec.NetworkName, "memory_mb": spec.MemoryMB, "vcpus": spec.VCPUs,
			},
		}
	}
	return nil
}

func (p *LibvirtDisposable) InspectReplaceHardware(name string) (Hardware, error) {
	raw, err := p.InspectDomainXML(name)
	if err != nil {
		return Hardware{}, err
	}
	if strings.TrimSpace(raw) == "" {
		return Hardware{}, nil
	}
	return ParseDomainHardware(raw)
}

func (p *LibvirtDisposable) InspectDomainXML(name string) (string, error) {
	if p == nil || p.Ops == nil {
		return "", &policy.Error{
			Code: domain.CodeUnknownState, Message: "domain XML inspect requires host ops",
		}
	}
	raw, ok, err := p.Ops.GetXML(name)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", &policy.Error{
			Code: domain.CodeOwnership, Message: "domain missing for XML inspect",
			Details: map[string]any{"name": name},
		}
	}
	return raw, nil
}

func (p *LibvirtDisposable) applyReplaceHardware(spec *Spec) error {
	hw, err := p.InspectReplaceHardware(spec.Name)
	if err != nil {
		return err
	}
	if hw.NetworkName != "" {
		spec.NetworkName = hw.NetworkName
		spec.MemoryMB = hw.MemoryMB
		spec.VCPUs = hw.VCPUs
	}
	return RequireReplaceHardware(*spec)
}
