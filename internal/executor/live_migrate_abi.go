package executor

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
)

// Source-only syntax/ABI inspection of the bounded observed BIOS/i440fx profile.
// No destination, filesystem, native handle, journal or execution grant is read.
// Raw secure XML and metadata values are never returned or included in errors.
type LiveMigrationSourceABI struct {
	VMID              string `json:"vm_id"`
	Version           int    `json:"version"`
	NodeID            string `json:"node_id"`
	UUID              string `json:"uuid"`
	Name              string `json:"native_name"`
	SourceXMLSHA256   string `json:"source_xml_sha256"`
	SourceShapeSHA256 string `json:"source_shape_sha256"`
	Machine           string `json:"machine"`
	CPUMode           string `json:"cpu_mode"`
	CPUModel          string `json:"cpu_model"`
	MemoryKiB         uint64 `json:"memory_kib"`
	VCPUs             int    `json:"vcpus"`
	DiskPath          string `json:"disk_path"`
	DiskTarget        string `json:"disk_target"`
	Network           string `json:"network"`
	MAC               string `json:"mac"`
	// Fixed false even on success: source syntax is NOT destination ABI, disk
	// equality/capacity, L2/continuity, TLS, freshness lease or native permission.
	NativeExecutionAllowed bool `json:"native_execution_allowed"`
}

type liveABINode struct {
	Name     xml.Name
	Attrs    []xml.Attr
	Text     string
	Children []*liveABINode
}

func (n *liveABINode) attr(k string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == k {
			return a.Value
		}
	}
	return ""
}
func (n *liveABINode) child(k string) *liveABINode {
	for _, c := range n.Children {
		if c.Name.Local == k {
			return c
		}
	}
	return nil
}
func abiFailure() error {
	return fmt.Errorf("source XML is outside the bounded live migration ABI profile")
}

// Each path/attribute is explicitly allowed; encoding/xml's usual silent
// skipping of unknown elements is unsuitable for migration resource closure.
var liveABIShape = map[string]string{
	"domain": "type", "domain/name": "", "domain/uuid": "", "domain/metadata": "",
	"domain/metadata/migration": "operation plan manifest", "domain/metadata/restore": "operation plan manifest",
	"domain/memory": "unit", "domain/currentMemory": "unit", "domain/vcpu": "placement",
	"domain/resource": "", "domain/resource/partition": "", "domain/os": "", "domain/os/type": "arch machine", "domain/os/boot": "dev",
	"domain/features": "", "domain/features/acpi": "", "domain/features/apic": "",
	"domain/cpu": "mode match check", "domain/cpu/model": "fallback", "domain/cpu/feature": "policy name",
	"domain/clock": "offset", "domain/on_poweroff": "", "domain/on_reboot": "", "domain/on_crash": "",
	"domain/devices": "", "domain/devices/emulator": "",
	"domain/devices/disk": "type device", "domain/devices/disk/driver": "name type cache", "domain/devices/disk/source": "file", "domain/devices/disk/target": "dev bus",
	"domain/devices/controller": "type index",
	"domain/devices/interface":  "type", "domain/devices/interface/mac": "address", "domain/devices/interface/source": "network", "domain/devices/interface/model": "type",
	"domain/devices/serial": "type", "domain/devices/serial/target": "type port", "domain/devices/serial/target/model": "name",
	"domain/devices/console": "type", "domain/devices/console/target": "type port",
	"domain/devices/input": "type bus", "domain/devices/video": "", "domain/devices/video/model": "type vram heads primary", "domain/devices/memballoon": "model",
	"domain/seclabel": "type model relabel",
}

func abiMetadataNS(ns string) bool {
	return ns == "urn:clavirt:cold-migration:1" || ns == "urn:clavirt:cold-restore:1"
}
func parseLiveABI(text string) (*liveABINode, error) {
	if len(text) == 0 || len(text) > 2<<20 {
		return nil, abiFailure()
	}
	d := xml.NewDecoder(strings.NewReader(text))
	var root *liveABINode
	var stack []*liveABINode
	var paths []string
	count := 0
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, abiFailure()
		}
		switch v := token.(type) {
		case xml.StartElement:
			count++
			if count > 256 || len(stack) >= 32 {
				return nil, abiFailure()
			}
			path := v.Name.Local
			if len(paths) > 0 {
				path = paths[len(paths)-1] + "/" + path
			}
			allowed, ok := liveABIShape[path]
			if strings.HasPrefix(path, "domain/devices/") && strings.HasSuffix(path, "/address") {
				parent := strings.TrimSuffix(path, "/address")
				switch parent {
				case "domain/devices/disk", "domain/devices/controller", "domain/devices/interface", "domain/devices/video", "domain/devices/memballoon":
					allowed = "type domain bus slot function"
					ok = true
				}
			}
			if !ok {
				return nil, abiFailure()
			}
			expectedNS := ""
			if path == "domain/metadata/migration" {
				expectedNS = "urn:clavirt:cold-migration:1"
			}
			if path == "domain/metadata/restore" {
				expectedNS = "urn:clavirt:cold-restore:1"
			}
			if v.Name.Space != expectedNS {
				return nil, abiFailure()
			}
			n := &liveABINode{Name: v.Name}
			attrs := map[xml.Name]bool{}
			for _, a := range v.Attr {
				if attrs[a.Name] {
					return nil, abiFailure()
				}
				attrs[a.Name] = true
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					if !abiMetadataNS(a.Value) {
						return nil, abiFailure()
					}
					continue
				}
				if a.Name.Space != "" || !strings.Contains(" "+allowed+" ", " "+a.Name.Local+" ") {
					return nil, abiFailure()
				}
				n.Attrs = append(n.Attrs, a)
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, abiFailure()
				}
				root = n
			} else {
				parent := stack[len(stack)-1]
				for _, other := range parent.Children {
					if other.Name == n.Name && path != "domain/cpu/feature" {
						return nil, abiFailure()
					}
				}
				parent.Children = append(parent.Children, n)
			}
			stack = append(stack, n)
			paths = append(paths, path)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, abiFailure()
			}
			n := stack[len(stack)-1]
			n.Text = strings.TrimSpace(n.Text)
			if n.Text != "" {
				switch paths[len(paths)-1] {
				case "domain/name", "domain/uuid", "domain/memory", "domain/currentMemory", "domain/vcpu", "domain/resource/partition", "domain/os/type", "domain/cpu/model", "domain/on_poweroff", "domain/on_reboot", "domain/on_crash", "domain/devices/emulator":
				default:
					return nil, abiFailure()
				}
				if len(n.Children) > 0 {
					return nil, abiFailure()
				}
			}
			stack = stack[:len(stack)-1]
			paths = paths[:len(paths)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if strings.TrimSpace(string(v)) != "" {
					return nil, abiFailure()
				}
			} else {
				stack[len(stack)-1].Text += string(v)
			}
		case xml.Directive, xml.ProcInst:
			return nil, abiFailure()
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, abiFailure()
	}
	return root, nil
}
func abiAttrs(n *liveABINode, want map[string]string) bool {
	if n == nil || len(n.Attrs) != len(want) {
		return false
	}
	for k, v := range want {
		if n.attr(k) != v {
			return false
		}
	}
	return true
}
func abiLeaf(n *liveABINode, value string) bool {
	return n != nil && len(n.Children) == 0 && n.Text == value
}
func abiChild(n *liveABINode, k string) *liveABINode {
	if n == nil {
		return nil
	}
	return n.child(k)
}
func abiText(n *liveABINode, k string) string {
	if c := abiChild(n, k); c != nil {
		return c.Text
	}
	return ""
}
func abiPCI(n *liveABINode, seen map[string]bool) bool {
	if n == nil || len(n.Attrs) != 5 || n.attr("type") != "pci" || len(n.Children) != 0 || n.Text != "" {
		return false
	}
	var values []uint64
	for i, k := range []string{"domain", "bus", "slot", "function"} {
		// Accept only the explicit hexadecimal syntax emitted by libvirt.
		// Go base-0 parsing also accepts underscores and other Go literals.
		raw := n.attr(k)
		if !strings.HasPrefix(raw, "0x") || len(raw) <= 2 {
			return false
		}
		for _, c := range raw[2:] {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		v, err := strconv.ParseUint(raw[2:], 16, 16)
		max := []uint64{0, 255, 31, 7}[i]
		if err != nil || v > max {
			return false
		}
		values = append(values, v)
	}
	key := fmt.Sprint(values)
	if seen[key] {
		return false
	}
	seen[key] = true
	return true
}
func InspectLiveMigrationSourceABI(text string, vm domain.VmRecord) (LiveMigrationSourceABI, error) {
	var out LiveMigrationSourceABI
	uuid, err := ParseAllowHostMutateUUID(vm.LibvirtUUID)
	if err != nil || uuid != vm.LibvirtUUID || uuid == "00000000-0000-0000-0000-000000000000" || vm.VmID == "" || vm.Name == "" || vm.LibvirtName == "" || vm.NodeID == "" || vm.Version < 1 || vm.State != domain.VmActive || !vm.DataProtected || len(vm.ImportedInventory) == 0 {
		return out, abiFailure()
	}
	root, err := parseLiveABI(text)
	if err != nil {
		return out, err
	}
	if !abiAttrs(root, map[string]string{"type": "kvm"}) || abiText(root, "name") != vm.LibvirtName || abiText(root, "uuid") != vm.LibvirtUUID {
		return out, abiFailure()
	}
	mem := root.child("memory")
	current := root.child("currentMemory")
	vcpu := root.child("vcpu")
	if !abiAttrs(mem, map[string]string{"unit": "KiB"}) || !abiAttrs(vcpu, map[string]string{"placement": "static"}) {
		return out, abiFailure()
	}
	kib, e1 := strconv.ParseUint(mem.Text, 10, 64)
	cpus, e2 := strconv.Atoi(vcpu.Text)
	if e1 != nil || e2 != nil || kib == 0 || kib > 64<<20 || cpus < 1 || cpus > 64 || vm.MemoryMB <= 0 || vm.MemoryMB > 65536 || kib != uint64(vm.MemoryMB)*1024 || cpus != vm.VCPUs {
		return out, abiFailure()
	}
	if current != nil && (!abiAttrs(current, map[string]string{"unit": "KiB"}) || current.Text != mem.Text) {
		return out, abiFailure()
	}
	osNode := root.child("os")
	cpu := root.child("cpu")
	features := root.child("features")
	devices := root.child("devices")
	if osNode == nil || len(osNode.Children) != 2 || !abiAttrs(osNode.child("type"), map[string]string{"arch": "x86_64", "machine": "pc-i440fx-10.0"}) || !abiLeaf(osNode.child("type"), "hvm") || !abiAttrs(osNode.child("boot"), map[string]string{"dev": "hd"}) || !abiAttrs(cpu, map[string]string{"mode": "custom", "match": "exact", "check": "full"}) || !abiAttrs(cpu.child("model"), map[string]string{"fallback": "forbid"}) || !abiLeaf(cpu.child("model"), "qemu64") || features == nil || len(features.Children) != 2 || features.child("acpi") == nil || features.child("apic") == nil || devices == nil {
		return out, abiFailure()
	}
	required := map[string]string{"svm": "disable", "x2apic": "require", "hypervisor": "require", "lahf_lm": "require"}
	if len(cpu.Children) != 5 {
		return out, abiFailure()
	}
	for _, c := range cpu.Children {
		if c.Name.Local == "model" {
			continue
		}
		policy, ok := required[c.attr("name")]
		if !ok || !abiAttrs(c, map[string]string{"policy": policy, "name": c.attr("name")}) {
			return out, abiFailure()
		}
		delete(required, c.attr("name"))
	}
	if len(required) != 0 {
		return out, abiFailure()
	}
	if n := root.child("resource"); n != nil && (len(n.Children) != 1 || !abiLeaf(n.child("partition"), "/machine")) {
		return out, abiFailure()
	}
	if n := root.child("clock"); n != nil && !abiAttrs(n, map[string]string{"offset": "utc"}) {
		return out, abiFailure()
	}
	for k, v := range map[string]string{"on_poweroff": "destroy", "on_reboot": "restart", "on_crash": "destroy"} {
		if n := root.child(k); n != nil && !abiLeaf(n, v) {
			return out, abiFailure()
		}
	}
	if n := root.child("seclabel"); n != nil && (!abiAttrs(n, map[string]string{"type": "dynamic", "model": "apparmor", "relabel": "yes"}) || len(n.Children) != 0) {
		return out, abiFailure()
	}
	if abiText(devices, "emulator") != "/usr/bin/qemu-system-x86_64" || len(devices.Children) != 9 {
		return out, abiFailure()
	}
	disk := devices.child("disk")
	nic := devices.child("interface")
	controller := devices.child("controller")
	serial := devices.child("serial")
	console := devices.child("console")
	input := devices.child("input")
	video := devices.child("video")
	balloon := devices.child("memballoon")
	if !abiAttrs(disk, map[string]string{"type": "file", "device": "disk"}) || len(disk.Children) != 4 || !abiAttrs(disk.child("driver"), map[string]string{"name": "qemu", "type": "qcow2", "cache": "none"}) || !abiAttrs(disk.child("target"), map[string]string{"dev": "vda", "bus": "virtio"}) {
		return out, abiFailure()
	}
	source := disk.child("source")
	if source == nil || len(source.Attrs) != 1 || source.attr("file") == "" {
		return out, abiFailure()
	}
	path := source.attr("file")
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.HasPrefix(path, "/platform/") || strings.ContainsRune(path, 0) {
		return out, abiFailure()
	}
	matches := 0
	for _, v := range vm.Volumes {
		if v.Path == path {
			if !v.DataProtected || (v.OwnerVmID != "" && v.OwnerVmID != vm.VmID) {
				return out, abiFailure()
			}
			matches++
		}
	}
	if matches != 1 {
		return out, abiFailure()
	}
	if !abiAttrs(nic, map[string]string{"type": "network"}) || len(nic.Children) != 4 || !abiAttrs(nic.child("model"), map[string]string{"type": "virtio"}) || !abiAttrs(nic.child("source"), map[string]string{"network": vm.NetworkName}) || vm.NetworkName == "" || !abiAttrs(nic.child("mac"), map[string]string{"address": vm.Mac}) {
		return out, abiFailure()
	}
	mac, err := net.ParseMAC(vm.Mac)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || strings.ToLower(mac.String()) != vm.Mac || vm.Mac == "00:00:00:00:00:00" {
		return out, abiFailure()
	}
	if !abiAttrs(controller, map[string]string{"type": "ide", "index": "0"}) || len(controller.Children) != 1 || !abiAttrs(input, map[string]string{"type": "mouse", "bus": "ps2"}) || !abiAttrs(balloon, map[string]string{"model": "virtio"}) || len(balloon.Children) != 1 || video == nil || len(video.Children) != 2 || !abiAttrs(video.child("model"), map[string]string{"type": "vga", "vram": "16384", "heads": "1", "primary": "yes"}) {
		return out, abiFailure()
	}
	if !abiAttrs(serial, map[string]string{"type": "pty"}) || len(serial.Children) != 1 || !abiAttrs(serial.child("target"), map[string]string{"type": "isa-serial", "port": "0"}) || len(serial.child("target").Children) != 1 || !abiAttrs(serial.child("target").child("model"), map[string]string{"name": "isa-serial"}) || !abiAttrs(console, map[string]string{"type": "pty"}) || len(console.Children) != 1 || !abiAttrs(console.child("target"), map[string]string{"type": "serial", "port": "0"}) {
		return out, abiFailure()
	}
	seen := map[string]bool{}
	for _, n := range []*liveABINode{disk, nic, controller, video, balloon} {
		if !abiPCI(n.child("address"), seen) {
			return out, abiFailure()
		}
	}
	canonical, _ := json.Marshal(root)
	return LiveMigrationSourceABI{VMID: vm.VmID, Version: vm.Version, NodeID: vm.NodeID, UUID: vm.LibvirtUUID, Name: vm.LibvirtName, SourceXMLSHA256: shaText(text), SourceShapeSHA256: shaText(string(canonical)), Machine: "pc-i440fx-10.0", CPUMode: "custom", CPUModel: "qemu64", MemoryKiB: kib, VCPUs: cpus, DiskPath: path, DiskTarget: "vda", Network: vm.NetworkName, MAC: vm.Mac, NativeExecutionAllowed: false}, nil
}
