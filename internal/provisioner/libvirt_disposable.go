package provisioner

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// LibvirtDisposable creates/replaces disposable guests via qemu-img + cloud-localds + DomainOps.
// Generation OS/seed paths are immutable; replace never deletes prior generation bytes.
// ADR-007: accepted-platform lifecycle via DomainOps only (no Ansible/SSH shell).
type LibvirtDisposable struct {
	PreinstalledQGA []string
	SSHSeed         func([]string) ([]string, error)
	SSDRoot         string // Internal compatibility name; configured by --storage-root, any storage medium.
	// OverlayRoot, when set (lab ENOSPC stand), holds VM generation/data paths while
	// base CAS remains under SSDRoot. Empty = use SSDRoot for everything.
	OverlayRoot          string
	Emulator             string
	Machine              string
	Ops                  DomainOps
	Attachments          *ProjectAttachments
	VMAttachments        map[string]*ProjectAttachments
	ProjectSecondaryData *domain.ProjectSecondaryData

	// Optional test doubles (nil = exec qemu-img / cloud-localds).
	OverlayWriter func(disk, base string, sizeGB int) error
	SeedWriter    func(spec Spec, seedPath string) error
	// VirtualSize, if set, replaces qemu-img info for overlay size admission.
	VirtualSize func(path string) (uint64, error)
	// Optional I/O fault injection for the cold DATA copy tests; nil = io.Copy.
	VolumeCopy func(io.Writer, io.Reader) (int64, error)
}

func (p *LibvirtDisposable) defaults() {
	if p.SSDRoot == "" {
		p.SSDRoot = DefaultStorageRoot
	}
	if p.Emulator == "" {
		p.Emulator = "/usr/bin/qemu-system-x86_64"
	}
	if p.Machine == "" {
		p.Machine = "pc-q35-10.0"
	}
}

func resolveBasePath(ssdRoot, imageDigest string) (string, error) {
	digest, err := normalizeDigest(imageDigest)
	if err != nil {
		return "", err
	}
	path := filepath.Join(ssdRoot, "base", "sha256", digest, "image.qcow2")
	p := &LibvirtDisposable{SSDRoot: ssdRoot}
	path, err = p.containPath(path)
	if err != nil {
		return "", err
	}
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() {
		return "", &policy.Error{
			Code: domain.CodeNotFound, Message: "base image missing under CAS",
			Details: map[string]any{"path": path, "image_digest": imageDigest},
		}
	}
	actual, err := fileSHA256(path)
	if err != nil {
		return "", err
	}
	if actual != digest {
		return "", denyOwnership("CAS base SHA-256 mismatch", map[string]any{"expected_sha256": digest, "actual_sha256": actual})
	}
	return path, nil
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return &policy.Error{
			Code: domain.CodeUnknownState, Message: "command failed: " + name,
			Details: map[string]any{"cmd": append([]string{name}, args...), "stderr": trimOut(out), "error": err.Error()},
		}
	}
	return nil
}

func trimOut(b []byte) string {
	s := string(b)
	if len(s) > 2000 {
		return s[len(s)-2000:]
	}
	return s
}

// createOverlay creates a NEW immutable overlay. Existing path → conflict (never unlink).
func (p *LibvirtDisposable) createOverlay(disk, base string, sizeGB int) error {
	if _, err := os.Lstat(disk); err == nil {
		return &policy.Error{
			Code: domain.CodeConflict, Message: "OS overlay path already exists (immutable generation)",
			Details: map[string]any{"path": disk},
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := p.assertOverlayCovers(base, sizeGB); err != nil {
		return err
	}
	if p.OverlayWriter != nil {
		return p.OverlayWriter(disk, base, sizeGB)
	}
	qemu, err := exec.LookPath("qemu-img")
	if err != nil {
		return &policy.Error{Code: domain.CodeInternal, Message: "qemu-img not found on PATH"}
	}
	if err := runCmd(qemu, "create", "-f", "qcow2", "-b", base, "-F", "qcow2", disk, fmt.Sprintf("%dG", sizeGB)); err != nil {
		return mapENOSPC(err)
	}
	return nil
}

func mapENOSPC(err error) error {
	pe, ok := err.(*policy.Error)
	if !ok {
		return err
	}
	blob := pe.Message
	if pe.Details != nil {
		if s, ok := pe.Details["stderr"].(string); ok {
			blob += " " + s
		}
		if s, ok := pe.Details["error"].(string); ok {
			blob += " " + s
		}
	}
	low := strings.ToLower(blob)
	if strings.Contains(low, "no space left") || strings.Contains(low, "enospc") {
		return &policy.Error{
			Code:    domain.CodeStorageFull,
			Message: "ENOSPC: no space left for image allocate",
			Details: pe.Details,
		}
	}
	return err
}

func (p *LibvirtDisposable) ensureDataDisk(spec Spec) (string, error) {
	dataName := spec.DataDiskName
	if dataName == "" {
		dataName = "data"
	}
	if err := validateSafeID("data_disk_name", dataName); err != nil {
		return "", err
	}
	path, err := p.containPath(p.dataPath(spec.Name, dataName))
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(path); err == nil {
		if err := denySymlink(path); err != nil {
			return "", err
		}
		if spec.PreviousGenerationID == "" {
			return "", denyOwnership("new VM cannot adopt existing DATA", nil)
		}
		// Reattach existing DATA when requested (create size) or on replace
		// (PreviousGenerationID set) even if executor omits DataDiskGB.
		if spec.DataDiskGB > 0 || spec.PreviousGenerationID != "" {
			return path, nil
		}
		return "", &policy.Error{
			Code: domain.CodeConflict, Message: "DATA disk path already exists but not requested",
			Details: map[string]any{"path": path},
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if spec.DataDiskGB <= 0 {
		return "", nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	qemu, err := exec.LookPath("qemu-img")
	if err != nil {
		return "", &policy.Error{Code: domain.CodeInternal, Message: "qemu-img not found on PATH"}
	}
	if err := runCmd(qemu, "create", "-f", "qcow2", path, fmt.Sprintf("%dG", spec.DataDiskGB)); err != nil {
		return "", mapENOSPC(err)
	}
	return path, nil
}

func xmlAttr(s string) string {
	r := strings.NewReplacer(
		`&`, "&amp;",
		`<`, "&lt;",
		`>`, "&gt;",
		`"`, "&quot;",
		`'`, "&apos;",
	)
	return r.Replace(s)
}

func yamlDoubleQuoted(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func (p *LibvirtDisposable) qgaSeed(digest string) string {
	install := "packages:\n  - qemu-guest-agent\n"
	if digest != "" && slices.Contains(p.PreinstalledQGA, digest) {
		install = "package_update: false\npackage_upgrade: false\n"
	}
	return install + "runcmd:\n  - [systemctl, enable, \"--now\", qemu-guest-agent]\n"
}

func (p *LibvirtDisposable) writeSeed(spec Spec, seedPath string) error {
	keys := spec.SSHAuthorizedKeys
	if p.SSHSeed != nil {
		var err error
		keys, err = p.SSHSeed(keys)
		if err != nil {
			return err
		}
	}
	if err := ValidateSSHKeys(keys); err != nil {
		return err
	}
	instanceID := seedInstanceID(spec)
	hostname := spec.GuestHostname
	if hostname == "" {
		hostname = spec.Name
	}
	var keyLines strings.Builder
	for _, k := range keys {
		// Keys are opaque; emit as YAML double-quoted scalars.
		keyLines.WriteString("          - ")
		keyLines.WriteString(yamlDoubleQuoted(k))
		keyLines.WriteByte('\n')
	}
	imageDigest, _ := normalizeDigest(spec.ImageDigest)
	userData := "#cloud-config\n" +
		"ssh_pwauth: false\ndisable_root: true\n" +
		"hostname: " + yamlDoubleQuoted(hostname) + "\n" +
		"manage_etc_hosts: true\n" +
		"users:\n" +
		"  - name: ansible\n" +
		"    lock_passwd: true\n" +
		"    sudo: ALL=(ALL) NOPASSWD:ALL\n" +
		"    shell: /bin/bash\n" +
		"    ssh_authorized_keys:\n" +
		keyLines.String() +
		p.qgaSeed(imageDigest)
	if slices.Contains(p.PreinstalledQGA, imageDigest) {
		userData += offlineHostKeySeed(instanceID)
	} else if spec.NetworkLinkDown && imageDigest == knownBaseDigests["debian13"] {
		// The pinned image generates keys in the network stage, but normally prints them after package installation.
		userData += `bootcmd:
  - [/usr/bin/systemd-run, --quiet, --no-block, --collect, --unit=clavirt-ssh-host-keys,
     --property=Type=oneshot, --property=After=cloud-init-network.service, --property=Before=cloud-final.service,
     --property=StandardOutput=tty, --property=TTYPath=/dev/ttyS0,
     /usr/lib/cloud-init/write-ssh-key-fingerprints, "", ""]
`
	}
	meta := "instance-id: " + yamlDoubleQuoted(instanceID) + "\n" +
		"local-hostname: " + yamlDoubleQuoted(hostname) + "\n"
	prefixBits := spec.IPv4PrefixBits
	if prefixBits == 0 {
		prefixBits = 24
	}
	gw := spec.Gateway
	if gw == "" {
		return fmt.Errorf("explicit gateway required")
	}
	if err := validateIP(gw); err != nil {
		return err
	}
	netCfg := "version: 2\n" +
		"ethernets:\n" +
		"  id0:\n" +
		"    match:\n" +
		"      macaddress: " + yamlDoubleQuoted(strings.ToLower(spec.MAC)) + "\n" +
		"    dhcp4: false\n" +
		"    addresses: [" + yamlDoubleQuoted(spec.IP+"/"+strconv.Itoa(prefixBits)) + "]\n"
	servers := spec.DNSServers
	if len(servers) == 0 {
		servers = []string{gw}
	}
	quotedServers := make([]string, len(servers))
	for i, server := range servers {
		quotedServers[i] = yamlDoubleQuoted(server)
	}
	if additional := p.attachmentsForVM(spec.Name).seedNetworking(spec.Name); additional != "" {
		netCfg += additional
	} else {
		netCfg += "    routes:\n" +
			"      - to: default\n" +
			"        via: " + yamlDoubleQuoted(gw) + "\n" +
			"    nameservers:\n" +
			"      addresses: [" + strings.Join(quotedServers, ", ") + "]\n"
	}

	td, err := os.MkdirTemp("", "kvm-seed-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(td)
	for name, content := range map[string]string{"user-data": userData, "meta-data": meta, "network-config": netCfg} {
		if err := os.WriteFile(filepath.Join(td, name), []byte(content), 0o600); err != nil {
			return err
		}
	}

	if _, err := os.Lstat(seedPath); err == nil {
		return &policy.Error{
			Code: domain.CodeConflict, Message: "seed path already exists (immutable generation)",
			Details: map[string]any{"path": seedPath},
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(seedPath), 0o755); err != nil {
		return err
	}
	if p.SeedWriter != nil {
		return p.SeedWriter(spec, seedPath)
	}
	cloudLocalds, err := exec.LookPath("cloud-localds")
	if err != nil {
		return &policy.Error{
			Code: domain.CodeInternal, Message: "cloud-localds not found on PATH",
			Details: map[string]any{"hint": "install cloud-image-utils on the hypervisor"},
		}
	}
	return runCmd(cloudLocalds, "-v", "--network-config", filepath.Join(td, "network-config"),
		seedPath, filepath.Join(td, "user-data"), filepath.Join(td, "meta-data"))
}

func (p *LibvirtDisposable) domainXML(spec Spec, disk, seed, data, domainUUID string) string {
	memKiB := spec.MemoryMB * 1024
	if spec.MemoryMB <= 0 {
		memKiB = 2048 * 1024
	}
	vcpus := spec.VCPUs
	if vcpus <= 0 {
		vcpus = 2
	}
	net := spec.NetworkName
	if net == "" {
		net = "hostbr"
	}
	link := ""
	if spec.NetworkLinkDown {
		link = "\n      <link state='down'/>"
	}
	serialLog := p.serialLogPath(spec.Name)
	dataDisk := ""
	if data != "" {
		serial := spec.Name
		if len(serial) > 12 {
			serial = serial[:12]
		}
		serial = serial + "-data"
		if len(serial) > 20 {
			serial = serial[:20]
		}
		dataDisk = fmt.Sprintf(`
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' discard='unmap'/>
      <source file='%s'/>
      <target dev='vdb' bus='virtio'/>
      <serial>%s</serial>
    </disk>`, xmlAttr(data), xmlAttr(serial))
	}
	return fmt.Sprintf(`<domain type='kvm'>
  <name>%s</name>
  <uuid>%s</uuid>
  <memory unit='KiB'>%d</memory>
  <currentMemory unit='KiB'>%d</currentMemory>
  <vcpu placement='static'>%d</vcpu>
  <os>
    <type arch='x86_64' machine='%s'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <cpu mode='host-passthrough' check='none' migratable='on'/>
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <devices>
    <emulator>%s</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' discard='unmap'/>
      <source file='%s'/>
      <target dev='vda' bus='virtio'/>
      <serial>%s</serial>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='%s'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
    </disk>%s
    <interface type='network'>
      <source network='%s'/>
      <mac address='%s'/>
      <model type='virtio'/>%s
    </interface>%s
    <serial type='pty'>
      <target type='isa-serial' port='0'/>
      <log file='%s' append='off'/>
    </serial>
    <console type='pty'>
      <target type='serial' port='0'/>
    </console>
    <channel type='unix'>
      <target type='virtio' name='org.qemu.guest_agent.0'/>
    </channel>
    <video>
      <model type='virtio' heads='1' primary='yes'/>
    </video>
    <memballoon model='virtio'/>
    <rng model='virtio'>
      <backend model='random'/>
    </rng>
  </devices>
</domain>
`, xmlAttr(spec.Name), xmlAttr(domainUUID), memKiB, memKiB, vcpus,
		xmlAttr(p.Machine), xmlAttr(p.Emulator), xmlAttr(disk), xmlAttr(spec.Name+"-boot"),
		xmlAttr(seed), dataDisk, xmlAttr(net), xmlAttr(spec.MAC), link, p.attachmentsForVM(spec.Name).domainInterfaces(spec.Name), xmlAttr(serialLog))
}

func NewDomainUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}

func (p *LibvirtDisposable) validateSpec(spec Spec, replace bool) error {
	if p.Ops == nil {
		return &policy.Error{Code: domain.CodeInternal, Message: "provisioner DomainOps required"}
	}
	if err := validateSafeID("name", spec.Name); err != nil {
		return err
	}
	if err := validateSafeID("generation_id", spec.GenerationID); err != nil {
		return err
	}
	if !reHex64.MatchString(spec.ConfigHash) {
		if err := validateSafeID("config_hash", spec.ConfigHash); err != nil {
			return err
		}
	}
	if spec.DataDiskName != "" {
		if err := validateSafeID("data_disk_name", spec.DataDiskName); err != nil {
			return err
		}
	}
	if spec.DataDiskGB < 0 {
		return denyUsage("negative DATA size", nil)
	}
	if err := validateIP(spec.IP); err != nil {
		return err
	}
	if net.ParseIP(spec.IP).To4() == nil {
		return denyUsage("seed profile requires IPv4", nil)
	}
	if spec.Gateway != "" && (net.ParseIP(spec.Gateway) == nil || net.ParseIP(spec.Gateway).To4() == nil) {
		return denyUsage("seed profile requires IPv4 gateway", nil)
	}
	if err := ValidateDNSServers(spec.DNSServers); err != nil {
		return err
	}
	if len(spec.DNSServers) > 0 && p.attachmentsForVM(spec.Name).seedNetworking(spec.Name) != "" {
		return denyUsage("DNS servers require standard seed networking", nil)
	}
	if err := validateMAC(spec.MAC); err != nil {
		return err
	}
	if _, err := normalizeDigest(spec.ImageDigest); err != nil {
		return err
	}
	if p.SSHSeed != nil {
		if _, err := p.SSHSeed(spec.SSHAuthorizedKeys); err != nil {
			return err
		}
	} else if err := ValidateSSHKeys(spec.SSHAuthorizedKeys); err != nil {
		return err
	}
	if spec.NetworkLinkDown && (!spec.StartStopped || spec.NetworkName == "" || replace) {
		return denyUsage("closed subnet port requires stopped creation on a named network", nil)
	}
	if spec.CreateUUID != "" && (replace || !spec.NetworkLinkDown || validateUUID(spec.CreateUUID) != nil) {
		return denyUsage("server create UUID requires a closed subnet port", nil)
	}
	if spec.IPv4PrefixBits != 0 && (replace || spec.IPv4PrefixBits < 8 || spec.IPv4PrefixBits > 30 || spec.NetworkName == "" || spec.Gateway == "") {
		return denyUsage("explicit IPv4 prefix requires creation on a named network with a gateway", nil)
	}
	if spec.NetworkName != "" {
		if err := validateSafeID("network_name", spec.NetworkName); err != nil {
			return err
		}
	}
	if replace {
		if err := validateUUID(spec.ExpectUUID); err != nil {
			return err
		}
		if spec.PreviousGenerationID == "" {
			return denyUsage("previous_generation_id required for replace", nil)
		}
		if err := validateSafeID("previous_generation_id", spec.PreviousGenerationID); err != nil {
			return err
		}
		if spec.PreviousGenerationID == spec.GenerationID {
			return denyUsage("generation_id must differ from previous_generation_id", nil)
		}
	} else if spec.ExpectUUID != "" {
		return denyUsage("expect_uuid must be empty on create", map[string]any{"expect_uuid": spec.ExpectUUID})
	}
	return nil
}

func (p *LibvirtDisposable) assertRefsOwned(name string, sources []string) error {
	root, err := filepath.Abs(p.vmRoot(name))
	if err != nil {
		return err
	}
	for _, src := range sources {
		abs, err := filepath.Abs(src)
		if err != nil {
			return denyOwnership("disk source not absolute", map[string]any{"path": src})
		}
		rel, err := filepath.Rel(root, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return denyForeign("domain disk source outside owned vm root", map[string]any{
				"path": src, "vm_root": root,
			})
		}
	}
	return nil
}

func (p *LibvirtDisposable) prepareGeneration(spec Spec) (disk, seed, data string, err error) {
	if spec.PreviousGenerationID == "" {
		name := spec.DataDiskName
		if name == "" {
			name = "data"
		}
		path, err := p.containPath(p.dataPath(spec.Name, name))
		if err != nil {
			return "", "", "", err
		}
		if _, err := os.Lstat(path); err == nil {
			return "", "", "", denyOwnership("new VM cannot adopt existing DATA", nil)
		} else if !os.IsNotExist(err) {
			return "", "", "", err
		}
	}
	diskGB := spec.DiskGB
	if diskGB <= 0 {
		diskGB = 10
	}
	base, err := resolveBasePath(p.SSDRoot, spec.ImageDigest)
	if err != nil {
		return "", "", "", err
	}
	if err := p.assertOverlayCovers(base, diskGB); err != nil {
		return "", "", "", err
	}
	genDir, err := p.containPath(p.genDir(spec.Name, spec.GenerationID))
	if err != nil {
		return "", "", "", err
	}
	disk, err = p.containPath(p.osPath(spec.Name, spec.GenerationID))
	if err != nil {
		return "", "", "", err
	}
	seed, err = p.containPath(p.seedPathGen(spec.Name, spec.GenerationID))
	if err != nil {
		return "", "", "", err
	}
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		return "", "", "", err
	}
	if err := p.createOverlay(disk, base, diskGB); err != nil {
		return "", "", "", err
	}
	if err := p.writeSeed(spec, seed); err != nil {
		return "", "", "", err
	}
	data, err = p.ensureDataDisk(spec)
	if err != nil {
		return "", "", "", err
	}
	return disk, seed, data, nil
}

func (p *LibvirtDisposable) Create(spec Spec) (Result, error) {
	p.defaults()
	if err := p.validateSpec(spec, false); err != nil {
		return Result{}, err
	}
	if err := p.attachmentsForVM(spec.Name).CheckCreate(spec.Name, spec.ConfigHash, spec.MAC, spec.NetworkLinkDown); err != nil {
		return Result{}, err
	}
	var defineOnly func(string) (string, error)
	if spec.StartStopped {
		definer, ok := p.Ops.(interface{ DefineXMLOnly(string) (string, error) })
		if !ok {
			return Result{}, fmt.Errorf("stopped create requires existing define-only backend")
		}
		defineOnly = definer.DefineXMLOnly
	}
	// Ownership: domain must be absent before any disk effects.
	if _, ok, err := p.Ops.LookupUUID(spec.Name); err != nil {
		return Result{}, err
	} else if ok {
		return Result{}, denyForeign("domain already exists; refuse create", map[string]any{"name": spec.Name})
	}
	disk, seed, data, err := p.prepareGeneration(spec)
	if err != nil {
		return Result{}, err
	}
	u := spec.CreateUUID
	if u == "" {
		u, err = NewDomainUUID()
		if err != nil {
			return Result{}, err
		}
	}
	xml := p.domainXML(spec, disk, seed, data, u)
	var got string
	if spec.StartStopped {
		got, err = defineOnly(xml)
	} else {
		got, err = p.Ops.DefineAndStart(xml)
	}
	if err != nil {
		return Result{}, err
	}
	if spec.CreateUUID != "" && !strings.EqualFold(got, spec.CreateUUID) {
		return Result{}, denyOwnership("defined subnet UUID differs from the original intent", nil)
	}
	details := map[string]any{
		"uuid": got, "disk": disk, "seed": seed,
		"generation_id": spec.GenerationID, "backend": "libvirt-direct",
	}
	if data != "" {
		details["data"] = data
	}
	return Result{Name: spec.Name, OK: true, Details: details}, nil
}

func (p *LibvirtDisposable) ReplaceGeneration(spec Spec) (Result, error) {
	p.defaults()
	if err := p.validateSpec(spec, true); err != nil {
		return Result{}, err
	}
	// Ownership / foreign deny BEFORE any host or disk mutation.
	gotUUID, ok, err := p.Ops.LookupUUID(spec.Name)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return Result{}, denyOwnership("domain missing for replace", map[string]any{"name": spec.Name})
	}
	if !strings.EqualFold(gotUUID, spec.ExpectUUID) {
		return Result{}, denyForeign("uuid mismatch; refuse replace", map[string]any{
			"expect": spec.ExpectUUID, "actual": gotUUID, "name": spec.Name,
		})
	}
	sources, srcOK, err := p.Ops.DiskSources(spec.Name)
	if err != nil {
		return Result{}, err
	}
	if !srcOK {
		return Result{}, denyOwnership("domain vanished before replace", map[string]any{"name": spec.Name})
	}
	if err := p.assertRefsOwned(spec.Name, sources); err != nil {
		return Result{}, err
	}
	if err := p.applyReplaceHardware(&spec); err != nil {
		return Result{}, err
	}

	prevDisk, err := p.containPath(p.osPath(spec.Name, spec.PreviousGenerationID))
	if err != nil {
		return Result{}, err
	}
	st, err := os.Lstat(prevDisk)
	if err != nil || st.IsDir() {
		return Result{}, &policy.Error{
			Code: domain.CodeNotFound, Message: "previous generation OS disk missing",
			Details: map[string]any{"path": prevDisk},
		}
	}
	if err := denySymlink(prevDisk); err != nil {
		return Result{}, err
	}
	prevHash, err := fileSHA256(prevDisk)
	if err != nil {
		return Result{}, err
	}

	// Prepare NEW generation first — never unlink previous.
	disk, seed, data, err := p.prepareGeneration(spec)
	if err != nil {
		return Result{}, err
	}

	// Fault recovery invariant: previous bytes/hash unchanged after new gen prep.
	afterHash, err := fileSHA256(prevDisk)
	if err != nil {
		return Result{}, err
	}
	if afterHash != prevHash {
		return Result{}, &policy.Error{
			Code: domain.CodeUnknownState, Message: "previous generation mutated during prepare; abort",
			Details: map[string]any{"path": prevDisk, "before": prevHash, "after": afterHash},
		}
	}

	if _, err := p.Ops.UndefineKeepStorage(spec.Name); err != nil {
		return Result{}, err
	}
	xml := p.domainXML(spec, disk, seed, data, strings.ToLower(spec.ExpectUUID))
	got, err := p.Ops.DefineAndStart(xml)
	if err != nil {
		return Result{}, err
	}
	// Re-check previous generation still preserved after redefine.
	finalHash, err := fileSHA256(prevDisk)
	if err != nil || finalHash != prevHash {
		return Result{}, &policy.Error{
			Code: domain.CodeUnknownState, Message: "previous generation not preserved after replace",
			Details: map[string]any{"path": prevDisk, "expect_hash": prevHash, "got_hash": finalHash, "stat_err": fmtErr(err)},
		}
	}
	details := map[string]any{
		"uuid": got, "disk": disk, "seed": seed, "rewrite": true,
		"generation_id": spec.GenerationID, "previous_generation_id": spec.PreviousGenerationID,
		"previous_os_sha256": prevHash, "backend": "libvirt-direct",
	}
	if data != "" {
		details["data"] = data
	}
	return Result{Name: spec.Name, OK: true, Details: details}, nil
}

func fmtErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Libvirt truncates the serial log on a cold start. bootcmd runs every
// boot, while runcmd would run only once per NoCloud instance. Wait until
// cloud-init has generated the host keys before reading the public file.
func offlineHostKeySeed(instanceID string) string {
	script := "k=open('/etc/ssh/ssh_host_ed25519_key.pub').read().split(); assert k[0]=='ssh-ed25519'; " +
		"f=open('/dev/ttyS0','w'); print(file=f); print('" + instanceID + "',k[0],k[1],file=f); f.close()"
	return "bootcmd:\n" +
		"  - [/usr/bin/systemd-run, --quiet, --no-block, --collect, --unit=clavirt-guest-host-key,\n" +
		"     --property=After=cloud-init-network.service, --property=Before=cloud-final.service,\n" +
		"     /usr/bin/python3, -I, -c, " + yamlDoubleQuoted(script) + "]\n"
}
