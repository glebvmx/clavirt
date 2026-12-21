package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/executor"
)

type migrationCPU struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Inner   string     `xml:",innerxml"`
}
type migrationGuestSpec struct {
	XMLName xml.Name
	Type    string `xml:"type,attr"`
	UUID    string `xml:"uuid"`
	Memory  struct {
		Unit  string `xml:"unit,attr"`
		Value uint64 `xml:",chardata"`
	} `xml:"memory"`
	VCPU uint64        `xml:"vcpu"`
	CPU  *migrationCPU `xml:"cpu"`
	OS   struct {
		Firmware string `xml:"firmware,attr"`
		Type     struct {
			Arch    string `xml:"arch,attr"`
			Machine string `xml:"machine,attr"`
			Value   string `xml:",chardata"`
		} `xml:"type"`
		Loader *struct {
			Path     string `xml:",chardata"`
			Type     string `xml:"type,attr"`
			Readonly string `xml:"readonly,attr"`
			Secure   string `xml:"secure,attr"`
		} `xml:"loader"`
		NVRAM *struct {
			Path   string `xml:",chardata"`
			Format string `xml:"format,attr"`
		} `xml:"nvram"`
		Features []struct {
			Name    string `xml:"name,attr"`
			Enabled string `xml:"enabled,attr"`
		} `xml:"firmware>feature"`
	} `xml:"os"`
	SMM *struct {
		State string `xml:"state,attr"`
	} `xml:"features>smm"`
	Emulator string `xml:"devices>emulator"`
	NICs     []struct {
		MAC struct {
			Address string `xml:"address,attr"`
		} `xml:"mac"`
	} `xml:"devices>interface"`
}
type migrationCapsEnum struct {
	Name   string   `xml:"name,attr"`
	Values []string `xml:"value"`
}
type migrationCaps struct {
	XMLName xml.Name
	Path    string `xml:"path"`
	Type    string `xml:"domain"`
	Machine string `xml:"machine"`
	Arch    string `xml:"arch"`
	VCPU    struct {
		Max uint64 `xml:"max,attr"`
	} `xml:"vcpu"`
	OS struct {
		Supported string              `xml:"supported,attr"`
		Enums     []migrationCapsEnum `xml:"enum"`
		Loader    struct {
			Supported string              `xml:"supported,attr"`
			Values    []string            `xml:"value"`
			Enums     []migrationCapsEnum `xml:"enum"`
		} `xml:"loader"`
		FirmwareFeatures struct {
			Supported string              `xml:"supported,attr"`
			Enums     []migrationCapsEnum `xml:"enum"`
		} `xml:"firmwareFeatures"`
	} `xml:"os"`
	SMM struct {
		Supported string `xml:"supported,attr"`
	} `xml:"features>smm"`
}
type migrationReadinessReader struct {
	Capabilities func(emulator, arch, machine, virt string) (string, error)
	CPU          func(emulator, arch, machine, virt, cpuXML string) (bool, error)
	FreeMemory   func() (uint64, error)
	Peers        func() ([]string, error)
}

func migrationEnumContains(enums []migrationCapsEnum, name, value string) bool {
	for _, enum := range enums {
		if enum.Name == name {
			for _, v := range enum.Values {
				if v == value {
					return true
				}
			}
		}
	}
	return false
}
func migrationListContains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func checkMigrationRuntime(text string, reader migrationReadinessReader) error {
	var guest migrationGuestSpec
	if len(text) == 0 || len(text) > 2<<20 || xml.Unmarshal([]byte(text), &guest) != nil || guest.XMLName.Local != "domain" || guest.Type != "kvm" || guest.OS.Type.Value != "hvm" || guest.OS.Type.Arch != "x86_64" || guest.OS.Type.Machine == "" || guest.CPU == nil || guest.VCPU == 0 || guest.Memory.Value == 0 {
		return fmt.Errorf("migration runtime profile unsupported or incomplete")
	}
	uuid, err := executor.ParseAllowHostMutateUUID(guest.UUID)
	if err != nil {
		return fmt.Errorf("migration runtime identity invalid")
	}
	mode := ""
	for _, attr := range guest.CPU.Attrs {
		if attr.Name.Local == "mode" {
			mode = attr.Value
		}
	}
	var cpu struct {
		Model string `xml:"model"`
	}
	cpuXML, err := xml.Marshal(guest.CPU)
	if err != nil || xml.Unmarshal(cpuXML, &cpu) != nil || mode != "custom" || strings.TrimSpace(cpu.Model) == "" {
		return fmt.Errorf("migration requires an explicit custom CPU model; unresolved host CPU modes unsupported")
	}
	multiplier := uint64(1024)
	switch strings.ToLower(guest.Memory.Unit) {
	case "", "kib":
	case "mib":
		multiplier = 1 << 20
	case "gib":
		multiplier = 1 << 30
	default:
		return fmt.Errorf("migration memory unit unsupported")
	}
	if guest.Memory.Value > math.MaxUint64/multiplier {
		return fmt.Errorf("migration memory size overflow")
	}
	memoryBytes := guest.Memory.Value * multiplier
	if reader.Capabilities == nil || reader.CPU == nil || reader.FreeMemory == nil || reader.Peers == nil {
		return migrationBootUnknown("migration runtime metadata unavailable")
	}
	// Never probe a request/source-supplied executable on the peer. Query its
	// trusted default, then require the source's explicit path to match it.
	capXML, err := reader.Capabilities("", guest.OS.Type.Arch, guest.OS.Type.Machine, guest.Type)
	if err != nil {
		return migrationBootUnknown("migration domain capabilities unavailable")
	}
	var caps migrationCaps
	if len(capXML) > 2<<20 || xml.Unmarshal([]byte(capXML), &caps) != nil || caps.XMLName.Local != "domainCapabilities" || caps.Arch != guest.OS.Type.Arch || caps.Machine != guest.OS.Type.Machine || caps.Type != guest.Type || !filepath.IsAbs(caps.Path) || filepath.Clean(caps.Path) != caps.Path || strings.TrimSpace(guest.Emulator) != caps.Path || caps.VCPU.Max < guest.VCPU || caps.OS.Supported != "yes" {
		return fmt.Errorf("migration emulator/architecture/machine/vCPU capability mismatch")
	}
	if guest.OS.Loader == nil {
		if guest.OS.Firmware != "" && guest.OS.Firmware != "bios" {
			return fmt.Errorf("migration firmware unresolved")
		}
		if guest.OS.NVRAM != nil {
			return fmt.Errorf("migration firmware/NVRAM profile unsupported")
		}
	} else {
		loader := guest.OS.Loader
		path := strings.TrimSpace(loader.Path)
		if caps.OS.Loader.Supported != "yes" || loader.Type != "pflash" || loader.Readonly != "yes" || !migrationListContains(caps.OS.Loader.Values, path) || !migrationEnumContains(caps.OS.Loader.Enums, "type", loader.Type) || !migrationEnumContains(caps.OS.Loader.Enums, "readonly", loader.Readonly) || guest.OS.NVRAM == nil || strings.TrimSpace(guest.OS.NVRAM.Path) == "" || (guest.OS.NVRAM.Format != "" && guest.OS.NVRAM.Format != "raw") {
			return fmt.Errorf("migration firmware loader or private raw NVRAM unsupported")
		}
		if loader.Secure != "" && !migrationEnumContains(caps.OS.Loader.Enums, "secure", loader.Secure) {
			return fmt.Errorf("migration firmware secure mode unsupported")
		}
		if guest.OS.Firmware != "" && !migrationEnumContains(caps.OS.Enums, "firmware", guest.OS.Firmware) {
			return fmt.Errorf("migration firmware selection unsupported")
		}
		for _, f := range guest.OS.Features {
			name := ""
			switch f.Name {
			case "secure-boot":
				name = "secureBoot"
			case "enrolled-keys":
				name = "enrolledKeys"
			default:
				return fmt.Errorf("migration firmware feature unsupported")
			}
			if caps.OS.FirmwareFeatures.Supported != "yes" || !migrationEnumContains(caps.OS.FirmwareFeatures.Enums, name, f.Enabled) {
				return fmt.Errorf("migration firmware feature unavailable")
			}
		}
	}
	if guest.SMM != nil && guest.SMM.State == "on" && caps.SMM.Supported != "yes" {
		return fmt.Errorf("migration SMM unavailable")
	}
	compatible, err := reader.CPU(caps.Path, caps.Arch, caps.Machine, caps.Type, string(cpuXML))
	if err != nil {
		return migrationBootUnknown("migration hypervisor CPU comparison unknown")
	}
	if !compatible {
		return fmt.Errorf("migration hypervisor CPU incompatible")
	}
	free, err := reader.FreeMemory()
	if err != nil || free == 0 {
		return migrationBootUnknown("migration free memory unknown")
	}
	if free < memoryBytes {
		return fmt.Errorf("migration free memory insufficient")
	}
	macs := map[string]bool{}
	for _, nic := range guest.NICs {
		mac, err := net.ParseMAC(nic.MAC.Address)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || macs[mac.String()] {
			return fmt.Errorf("migration MAC inventory invalid")
		}
		macs[mac.String()] = true
	}
	peers, err := reader.Peers()
	if err != nil {
		return migrationBootUnknown("migration peer MAC observation unknown")
	}
	for _, peerXML := range peers {
		var peer migrationGuestSpec
		if len(peerXML) > 2<<20 || xml.Unmarshal([]byte(peerXML), &peer) != nil || peer.UUID == "" {
			return migrationBootUnknown("migration peer identity inventory unknown")
		}
		if peer.UUID == uuid {
			continue
		} // separate op-marker checks own this UUID
		for _, nic := range peer.NICs {
			mac, err := net.ParseMAC(nic.MAC.Address)
			if err != nil {
				return migrationBootUnknown("migration peer MAC inventory unknown")
			}
			if macs[mac.String()] {
				return fmt.Errorf("migration peer MAC collision")
			}
		}
	}
	return nil
}
