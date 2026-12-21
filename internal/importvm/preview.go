// Package importvm discovers persistent VM resources without admitting or mutating them.
package importvm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Source exposes only reads. NodeID is explicit operator configuration, not a guessed hostname.
type Source struct {
	// Explicit local adoption accepts only the observed default cgroup partition.
	AllowMachinePartition  bool
	AllowAdoptionResources bool
	AllowManagedRNG        bool
	NodeID                 string
	Lookup                 func(string) (name, state string, err error)
	// XML resolves a persistent domain by UUID, not a reusable name.
	XML       func(string) (string, error)
	ImageInfo func(context.Context, string, string) (ImageInfo, error)
	PeerXML   func() ([]string, error)
	PeerChain func(context.Context, string, string) ([]ImageInfo, error)
}

type Preview struct {
	ResourcePartition     string          `json:"resource_partition,omitempty"`
	SchemaVersion         int             `json:"schema_version"`
	MetadataOrigin        string          `json:"metadata_origin,omitempty"`
	NodeID                string          `json:"node_id"`
	UUID                  string          `json:"libvirt_uuid"`
	Name                  string          `json:"name"`
	State                 string          `json:"observed_state"`
	XMLSHA256             string          `json:"xml_sha256"`
	Fingerprint           string          `json:"fingerprint"`
	Supported             bool            `json:"supported"`
	CommitReady           bool            `json:"commit_ready"` // Always false in IMP-01; this is not an admission token.
	Unsupported           []string        `json:"unsupported_reasons"`
	Hardware              Hardware        `json:"hardware"`
	Firmware              string          `json:"firmware"`
	Files                 []File          `json:"files"`
	Disks                 []Disk          `json:"disks"`
	NICs                  []NIC           `json:"nics"`
	Devices               []string        `json:"device_types"`
	RuntimeDevices        []RuntimeDevice `json:"runtime_devices,omitempty"`
	ExistingVMID          string          `json:"existing_vm_id,omitempty"`
	GuestIPsKnown         bool            `json:"guest_ips_known"`
	Ownership             string          `json:"ownership"`
	ExistingVersion       *int            `json:"existing_version,omitempty"`
	ExistingDataProtected *bool           `json:"existing_data_protected,omitempty"`
}

type Hardware struct {
	CPUPeriod        uint64 `json:"cpu_period,omitempty"`
	CPUQuota         int64  `json:"cpu_quota,omitempty"`
	MemoryKiB        uint64 `json:"memory_kib"`
	CurrentMemoryKiB uint64 `json:"current_memory_kib"`
	VCPUs            uint64 `json:"vcpus"`
	CurrentVCPUs     uint64 `json:"current_vcpus"`
	Arch             string `json:"arch"`
	Machine          string `json:"machine"`
	CPUMode          string `json:"cpu_mode"`
	CPUModel         string `json:"cpu_model"`
}

type File struct {
	Identity   string `json:"identity"`
	Path       string `json:"path"`
	Role       string `json:"role"`
	Size       int64  `json:"size_bytes"`
	ModifiedNS int64  `json:"modified_ns"`
	Protection string `json:"protection"`
}
type RuntimeDevice struct {
	Type    string `json:"type"`
	Backend string `json:"backend,omitempty"`
	Target  string `json:"target,omitempty"`
}
type Disk struct {
	Empty    bool        `json:"empty,omitempty"`
	Target   string      `json:"target"`
	Bus      string      `json:"bus"`
	Device   string      `json:"device"`
	ReadOnly bool        `json:"read_only"`
	Chain    []ImageInfo `json:"chain"` // top first; bases are dependencies, never assumed exclusive.
}
type NIC struct {
	Type   string `json:"type"`
	Source string `json:"source"`
	MAC    string `json:"mac"`
	Model  string `json:"model"`
}

// node keeps resource-bearing XML explicit; original XML never enters the API response.
type node struct {
	Name     xml.Name   `xml:"-"`
	Attrs    []xml.Attr `xml:",any,attr"`
	Text     string     `xml:",chardata"`
	Children []node     `xml:",any"`
}

// XMLName must be named XMLName for encoding/xml to bind it.
func (n *node) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type plain node
	var v plain
	if err := d.DecodeElement(&v, &start); err != nil {
		return err
	}
	*n = node(v)
	n.Name = start.Name
	return nil
}
func (n node) attr(k string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == k {
			return a.Value
		}
	}
	return ""
}
func (n node) all(k string) []node {
	var out []node
	for _, c := range n.Children {
		if c.Name.Local == k {
			out = append(out, c)
		}
	}
	return out
}
func (n node) one(k string) node {
	a := n.all(k)
	if len(a) == 1 {
		return a[0]
	}
	return node{}
}
func (n node) text() string      { return strings.TrimSpace(n.Text) }
func (n node) has(k string) bool { return len(n.all(k)) != 0 }
func digest(b []byte) string     { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (p *Preview) reject(reason string) {
	for _, s := range p.Unsupported {
		if s == reason {
			return
		}
	}
	p.Unsupported = append(p.Unsupported, reason)
}

// regular refuses symlinks, devices, directories and inaccessible dependencies.
func regular(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("non-canonical local path")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, fmt.Errorf("unavailable or symlink resource")
	}
	st0, err := os.Lstat(path)
	if err != nil || !st0.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular resource")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("unreadable resource")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular resource")
	}
	return st, nil
}
func (p *Preview) addFile(path, role string) bool {
	st, err := regular(path)
	if err != nil {
		p.reject("resource_unavailable_or_unsupported")
		return false
	}
	for _, f := range p.Files {
		if f.Path == path {
			if (role == "character_log" || f.Role == "character_log") && role != f.Role {
				p.reject("character_log_resource_alias")
				return false
			}
			return true
		}
	}
	p.Files = append(p.Files, File{Identity: fileIdentity(st), Path: path, Role: role, Size: st.Size(), ModifiedNS: st.ModTime().UnixNano(), Protection: "external_protected"})
	return true
}
func memory(n node) (uint64, bool) {
	v, e := strconv.ParseUint(n.text(), 10, 64)
	if e != nil || v == 0 {
		return 0, false
	}
	var mult uint64
	switch strings.ToLower(n.attr("unit")) {
	case "", "k", "kib":
		mult = 1
	case "m", "mib":
		mult = 1024
	case "g", "gib":
		mult = 1024 * 1024
	case "b", "bytes":
		if v%1024 != 0 {
			return 0, false
		}
		return v / 1024, true
	default:
		return 0, false
	}
	if v > ^uint64(0)/mult {
		return 0, false
	}
	return v * mult, true
}

// Discover supports a bounded, shutoff, persistent, local-file profile. It neither
// writes the journal nor freezes the VM. IMP-02 must repeat discovery at commit.
func Discover(ctx context.Context, src Source, uuid string) (Preview, error) {
	p := Preview{SchemaVersion: 1, NodeID: src.NodeID, UUID: uuid, Ownership: "external_unverified", Unsupported: []string{}, Files: []File{}, Disks: []Disk{}, NICs: []NIC{}, Devices: []string{}}
	if strings.TrimSpace(src.NodeID) != src.NodeID || src.NodeID == "" || len(src.NodeID) > 128 || src.Lookup == nil || src.XML == nil || src.ImageInfo == nil {
		return p, fmt.Errorf("import discovery unavailable")
	}
	name, state, err := src.Lookup(uuid)
	if err != nil {
		return p, fmt.Errorf("domain lookup failed")
	}
	p.Name = name
	p.State = state
	raw, err := src.XML(uuid)
	if err != nil {
		return p, fmt.Errorf("persistent XML unavailable")
	}
	if len(raw) > 1<<20 {
		return p, fmt.Errorf("domain XML exceeds discovery limit")
	}
	var root node
	if err := xml.Unmarshal([]byte(raw), &root); err != nil || root.Name.Local != "domain" {
		return p, fmt.Errorf("invalid domain XML")
	}
	if root.one("uuid").text() != uuid || root.one("name").text() != name {
		return p, fmt.Errorf("domain identity changed")
	}
	p.XMLSHA256 = digest([]byte(raw))
	if root.attr("type") != "kvm" && root.attr("type") != "qemu" {
		p.reject("unsupported_domain_type")
	}
	if state != "shutoff" {
		if state == "running" {
			p.reject("requires_shutoff")
		} else {
			p.reject("unsupported_domain_state")
		}
		return finish(p), nil
	}
	var ok bool
	p.Hardware.MemoryKiB, ok = memory(root.one("memory"))
	if !ok {
		p.reject("unsupported_memory")
	}
	p.Hardware.CurrentMemoryKiB = p.Hardware.MemoryKiB
	if root.has("currentMemory") {
		p.Hardware.CurrentMemoryKiB, ok = memory(root.one("currentMemory"))
		if !ok {
			p.reject("unsupported_memory")
		}
	}
	cpu := root.one("vcpu")
	p.Hardware.VCPUs, err = strconv.ParseUint(cpu.text(), 10, 32)
	if err != nil || p.Hardware.VCPUs == 0 {
		p.reject("unsupported_vcpu")
	}
	p.Hardware.CurrentVCPUs = p.Hardware.VCPUs
	if cpu.attr("current") != "" {
		p.Hardware.CurrentVCPUs, err = strconv.ParseUint(cpu.attr("current"), 10, 32)
		if err != nil || p.Hardware.CurrentVCPUs == 0 || p.Hardware.CurrentVCPUs > p.Hardware.VCPUs {
			p.reject("unsupported_vcpu")
		}
	}
	osNode := root.one("os")
	osType := osNode.one("type")
	p.Hardware.Arch = osType.attr("arch")
	p.Hardware.Machine = osType.attr("machine")
	p.Hardware.CPUMode = root.one("cpu").attr("mode")
	p.Hardware.CPUModel = root.one("cpu").one("model").text()
	if osType.text() != "hvm" || p.Hardware.Arch == "" || p.Hardware.Machine == "" {
		p.reject("unsupported_machine")
	}
	if root.has("memoryBacking") || root.has("launchSecurity") || root.has("keywrap") || root.has("commandline") || root.has("numatune") || root.has("sysinfo") || root.has("maxMemory") || root.has("iothreadids") {
		p.reject("unsupported_host_dependency")
	}
	if root.has("cputune") {
		tune := root.one("cputune")
		period, quota := tune.one("period"), tune.one("quota")
		pv, pe := strconv.ParseUint(period.text(), 10, 64)
		qv, qe := strconv.ParseInt(quota.text(), 10, 64)
		if !src.AllowAdoptionResources || len(root.all("cputune")) != 1 || !plainShape(tune, nil, 2) || !plainShape(period, nil, 0) || !plainShape(quota, nil, 0) || tune.text() != "" || pe != nil || qe != nil || pv != 100000 || (qv != 200000 && qv != 800000) {
			p.reject("unsupported_host_dependency")
		} else {
			p.Hardware.CPUPeriod, p.Hardware.CPUQuota = pv, qv
		}
	}
	if root.has("resource") {
		r := root.one("resource")
		part := r.one("partition")
		if !src.AllowMachinePartition || len(root.all("resource")) != 1 || r.Name.Space != "" || len(r.Attrs) != 0 || r.text() != "" || len(r.Children) != 1 || part.Name.Space != "" || len(part.Attrs) != 0 || len(part.Children) != 0 || part.text() != "/machine" {
			p.reject("unsupported_host_dependency")
		} else {
			p.ResourcePartition = "/machine"
		}
	}
	p.Firmware = "bios"
	if osNode.has("loader") || osNode.has("nvram") || osNode.attr("firmware") == "efi" {
		p.Firmware = "uefi"
		loader := osNode.one("loader")
		nv := osNode.one("nvram")
		if loader.attr("type") != "pflash" || loader.attr("readonly") != "yes" || nv.text() == "" || (nv.attr("format") != "" && nv.attr("format") != "raw") {
			p.reject("unsupported_firmware")
		} else {
			p.addFile(loader.text(), "firmware_loader")
			p.addFile(nv.text(), "nvram")
			if nv.attr("template") != "" {
				p.addFile(nv.attr("template"), "firmware_template")
			}
		}
	} else if osNode.attr("firmware") != "" && osNode.attr("firmware") != "bios" {
		p.reject("unsupported_firmware")
	}
	for _, tag := range []string{"kernel", "initrd", "dtb", "bootloader"} {
		if osNode.has(tag) || root.has(tag) {
			p.reject("unsupported_boot_dependency")
		}
	}
	devices := root.one("devices")
	targets := map[string]bool{}
	macs := map[string]bool{}
	for _, dev := range devices.Children {
		p.Devices = append(p.Devices, dev.Name.Local)
		switch dev.Name.Local {
		case "disk":
			if len(p.Disks) >= 16 {
				p.reject("too_many_disks")
				continue
			}
			d := Disk{Target: dev.one("target").attr("dev"), Bus: dev.one("target").attr("bus"), Device: dev.attr("device"), ReadOnly: dev.has("readonly"), Chain: []ImageInfo{}}
			if d.Target == "" || targets[d.Target] {
				p.reject("duplicate_or_missing_disk_target")
			}
			targets[d.Target] = true
			format := dev.one("driver").attr("type")
			path := dev.one("source").attr("file")
			if dev.attr("type") != "file" || (d.Device != "disk" && d.Device != "cdrom") || dev.has("shareable") || dev.has("encryption") || dev.has("auth") || dev.has("dataStore") || (format != "qcow2" && format != "raw") || (d.Device == "cdrom" && (!d.ReadOnly || format != "raw")) {
				p.reject("unsupported_disk")
				p.Disks = append(p.Disks, d)
				continue
			}
			if path == "" && d.Device == "cdrom" && d.ReadOnly && !dev.has("source") {
				d.Empty = true
				p.Disks = append(p.Disks, d)
				continue
			}
			if !p.addFile(path, "disk") {
				p.Disks = append(p.Disks, d)
				continue
			}
			chain, err := inspectChain(ctx, src.ImageInfo, path, format)
			if err != nil {
				p.reject("image_metadata_unavailable_or_unsupported")
			} else {
				d.Chain = chain
				for i, im := range chain {
					role := "backing_dependency"
					if i == 0 {
						role = "disk"
					}
					p.addFile(im.Filename, role)
				}
				// XML backingStore may be omitted. If present it must agree with actual image metadata.
				bs := dev.one("backingStore")
				i := 1
				for bs.attr("type") != "" {
					if i >= len(chain) || bs.attr("type") != "file" || bs.one("source").attr("file") != chain[i].Filename {
						p.reject("xml_backing_chain_mismatch")
						break
					}
					i++
					bs = bs.one("backingStore")
				}
			}
			p.Disks = append(p.Disks, d)
		case "interface":
			nic := NIC{Type: dev.attr("type"), MAC: dev.one("mac").attr("address"), Model: dev.one("model").attr("type")}
			if nic.Type == "network" {
				nic.Source = dev.one("source").attr("network")
			} else if nic.Type == "bridge" {
				nic.Source = dev.one("source").attr("bridge")
			} else {
				p.reject("unsupported_network")
			}
			mac, e := net.ParseMAC(nic.MAC)
			if e != nil || len(mac) != 6 || nic.Source == "" || nic.Model == "" || macs[strings.ToLower(nic.MAC)] {
				p.reject("invalid_network_identity")
			}
			macs[strings.ToLower(nic.MAC)] = true
			if dev.has("virtualport") || dev.has("filterref") || dev.has("script") || dev.has("backend") {
				p.reject("unsupported_network_dependency")
			}
			p.NICs = append(p.NICs, nic)
		case "controller", "input", "video", "memballoon", "graphics", "audio", "sound", "watchdog", "panic":
			// File-backed graphics/firmware state is outside the initial profile.
			if dev.has("source") {
				p.reject("unsupported_device_dependency")
			}
		case "channel":
			target := dev.one("target")
			if dev.attr("type") != "unix" || target.attr("type") != "virtio" || target.attr("name") != "org.qemu.guest_agent.0" || dev.has("source") {
				p.reject("unsupported_channel")
			} else {
				p.RuntimeDevices = append(p.RuntimeDevices, RuntimeDevice{Type: "guest_agent_channel", Target: target.attr("name")})
			}
		case "rng":
			backend := dev.one("backend")
			path := backend.text()
			validPath := path == "/dev/urandom" || src.AllowManagedRNG && path == "/dev/random"
			if dev.attr("model") != "virtio" || backend.attr("model") != "random" || !validPath {
				p.reject("unsupported_rng")
			} else {
				st, err := os.Lstat(path)
				if err != nil || st.Mode()&os.ModeCharDevice == 0 {
					p.reject("rng_backend_unavailable")
				} else {
					p.RuntimeDevices = append(p.RuntimeDevices, RuntimeDevice{Type: "virtio_rng", Backend: path})
				}
			}
		case "serial", "console":
			if dev.attr("type") == "file" && src.AllowAdoptionResources {
				path, ok := adoptionCharacterFile(dev)
				if !ok {
					p.reject("unsupported_character_device")
				} else {
					p.addFile(path, "character_log")
				}
			} else if dev.attr("type") != "pty" {
				p.reject("unsupported_character_device")
			}
		case "emulator":
			if !p.addFile(dev.text(), "host_emulator") {
				p.reject("unsupported_emulator")
			}
		default:
			p.reject("unsupported_device")
		}
	}
	for _, log := range p.Files {
		if log.Role != "character_log" {
			continue
		}
		for _, other := range p.Files {
			if other.Role == "character_log" {
				continue
			}
			same, err := pathsAlias(log.Path, other.Path)
			if err != nil || same {
				p.reject("character_log_resource_alias")
			}
		}
	}
	if len(p.Disks) == 0 {
		p.reject("no_disks")
	}
	name2, state2, err := src.Lookup(uuid)
	if err != nil || name2 != name || state2 != state {
		return p, fmt.Errorf("domain changed during discovery")
	}
	raw2, err := src.XML(uuid)
	if err != nil || raw2 != raw {
		return p, fmt.Errorf("domain XML changed during discovery")
	}
	for _, f := range p.Files {
		st, err := regular(f.Path)
		if err != nil || st.Size() != f.Size || st.ModTime().UnixNano() != f.ModifiedNS || fileIdentity(st) != f.Identity {
			return p, fmt.Errorf("resource changed during discovery")
		}
	}
	return finish(p), nil
}
func finish(p Preview) Preview {
	p.Fingerprint = ""
	p.Supported = len(p.Unsupported) == 0
	b, _ := json.Marshal(p)
	p.Fingerprint = digest(b)
	return p
}

// WithExisting binds the preview to the current journal version without writing it.
func (p Preview) WithExisting(vmID string, version int, dataProtected bool) Preview {
	p.ExistingVMID = vmID
	p.ExistingVersion = &version
	p.ExistingDataProtected = &dataProtected
	p.Ownership = "journal_enrolled"
	return finish(p)
}

func fileIdentity(st os.FileInfo) string {
	if native, ok := st.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", native.Dev, native.Ino)
	}
	return "unavailable"
}
