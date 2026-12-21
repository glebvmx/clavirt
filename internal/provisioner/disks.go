package provisioner

import (
	"encoding/xml"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// LiveDisk is one domain <disk> with type/target/source (file, block, or network).
type LiveDisk struct {
	Type     string
	Device   string
	Target   string
	File     string
	BlockDev string
	Protocol string
	Name     string
	Serial   string
}

type domainDiskXML struct {
	XMLName xml.Name `xml:"domain"`
	UUID    string   `xml:"uuid"`
	Devices struct {
		Disks []struct {
			Type   string `xml:"type,attr"`
			Device string `xml:"device,attr"`
			Source struct {
				File     string `xml:"file,attr"`
				Dev      string `xml:"dev,attr"`
				Protocol string `xml:"protocol,attr"`
				Name     string `xml:"name,attr"`
			} `xml:"source"`
			Target struct {
				Dev string `xml:"dev,attr"`
			} `xml:"target"`
			Serial string `xml:"serial"`
		} `xml:"disk"`
	} `xml:"devices"`
}

// ParseDomainDisks returns every <disk>, including block/network. Nothing is skipped.
func ParseDomainDisks(raw string) (uuid string, disks []LiveDisk, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil, &policy.Error{
			Code: domain.CodeUnknownState, Message: "live domain XML is empty",
		}
	}
	var doc domainDiskXML
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil {
		return "", nil, &policy.Error{
			Code: domain.CodeUnknownState, Message: "cannot parse domain disk XML",
			Details: map[string]any{"err": err.Error()},
		}
	}
	uuid = strings.TrimSpace(doc.UUID)
	if uuid == "" {
		return "", nil, &policy.Error{
			Code: domain.CodeUnknownState, Message: "live domain XML missing uuid",
		}
	}
	for _, d := range doc.Devices.Disks {
		ld := LiveDisk{
			Type:     strings.TrimSpace(d.Type),
			Device:   strings.TrimSpace(d.Device),
			Target:   strings.TrimSpace(d.Target.Dev),
			File:     strings.TrimSpace(d.Source.File),
			BlockDev: strings.TrimSpace(d.Source.Dev),
			Protocol: strings.TrimSpace(d.Source.Protocol),
			Name:     strings.TrimSpace(d.Source.Name),
			Serial:   strings.TrimSpace(d.Serial),
		}
		if ld.Target == "" {
			return uuid, nil, &policy.Error{
				Code: domain.CodeUnknownState, Message: "live disk missing target dev",
			}
		}
		if ld.InferredType() == "" {
			return uuid, nil, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "live disk type/source is mixed or unknown",
				Details: map[string]any{"target": ld.Target, "type": ld.Type},
			}
		}
		disks = append(disks, ld)
	}
	if len(disks) == 0 {
		return uuid, nil, &policy.Error{
			Code: domain.CodeUnknownState, Message: "live domain XML has no disks",
		}
	}
	return uuid, disks, nil
}

func (d LiveDisk) InferredType() string {
	t := strings.ToLower(strings.TrimSpace(d.Type))
	file, block, net := d.File != "", d.BlockDev != "", d.Protocol != "" || d.Name != ""
	n := 0
	if file {
		n++
	}
	if block {
		n++
	}
	if net {
		n++
	}
	if n > 1 {
		return ""
	}
	if t != "" {
		return t
	}
	if file {
		return "file"
	}
	if block {
		return "block"
	}
	if net {
		return "network"
	}
	return ""
}

func (d LiveDisk) DeviceKind() string {
	if d.Device == "" {
		return "disk"
	}
	return d.Device
}

func (d LiveDisk) IsOSFile(target, overlay string) bool {
	if d.DeviceKind() != "disk" || d.Target != target {
		return false
	}
	if d.InferredType() != "file" {
		return false
	}
	return d.File != "" && overlay != "" && d.File == overlay
}
