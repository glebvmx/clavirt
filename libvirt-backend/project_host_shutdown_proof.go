//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"golang.org/x/sys/unix"
	"libvirt.org/go/libvirt"
)

type HostShutdownFileIdentity = domain.HostShutdownFileIdentity
type HostShutdownDomainProof = domain.HostShutdownDomainProof

// VerifyHostShutdownDACRestore permits only the restrictive DAC baselabel to
// root:root transition on a stopped guest. Capabilities and inactive XML are
// read from the same libvirt connection; unknown models and per-domain labels
// fail closed. This proves file identity, not who performed the chown.
func (n *ProjectNetworkRuntime) VerifyHostShutdownDACRestore(ctx context.Context, vm domain.VmRecord, original, observed domain.HostShutdownDomainProof) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := n.reader.source.GuardHost(); err != nil {
		return err
	}
	dom, err := n.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return err
	}
	defer dom.Free()
	state, _, err := dom.GetState()
	if err != nil || state != libvirt.DOMAIN_SHUTOFF {
		return fmt.Errorf("DAC restore requires a stopped guest")
	}
	raw, err := dom.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	if err != nil {
		return err
	}
	caps, err := n.backend.Conn.GetCapabilities()
	if err != nil {
		return err
	}
	if err := verifyHostShutdownDACRestore(original, observed, raw, caps); err != nil {
		return err
	}
	// Re-read the file identities and native state after checking capabilities;
	// the policy decision must not admit a stale observation.
	repeated, err := hostShutdownDomainProof(vm, raw)
	if err != nil || repeated.UUID != observed.UUID || repeated.XMLSHA256 != observed.XMLSHA256 || !reflect.DeepEqual(repeated.Protected, observed.Protected) {
		return fmt.Errorf("DAC protected identity changed during verification")
	}
	again, err := dom.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	state, _, stateErr := dom.GetState()
	if err != nil || again != raw || stateErr != nil || state != libvirt.DOMAIN_SHUTOFF {
		return fmt.Errorf("DAC domain changed during verification")
	}
	return n.reader.source.GuardHost()
}

func verifyHostShutdownDACRestore(original, observed HostShutdownDomainProof, inactive, capabilities string) error {
	var domainXML struct {
		Type string `xml:"type,attr"`
	}
	if err := xml.Unmarshal([]byte(inactive), &domainXML); err != nil || (domainXML.Type != "kvm" && domainXML.Type != "qemu") {
		return fmt.Errorf("DAC domain type unavailable")
	}
	// Any explicit label might override the host baselabel on the domain or a disk.
	dec := xml.NewDecoder(strings.NewReader(inactive))
	for {
		token, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
		if element, ok := token.(xml.StartElement); ok && element.Name.Local == "seclabel" {
			return fmt.Errorf("explicit security label prevents DAC restore")
		}
	}
	sum := sha256.Sum256([]byte(inactive))
	if fmt.Sprintf("%x", sum) != original.XMLSHA256 {
		return fmt.Errorf("DAC domain XML differs")
	}
	var caps struct {
		Host struct {
			Models []struct {
				Model  string `xml:"model"`
				Labels []struct {
					Type  string `xml:"type,attr"`
					Value string `xml:",chardata"`
				} `xml:"baselabel"`
			} `xml:"secmodel"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal([]byte(capabilities), &caps); err != nil {
		return err
	}
	var label string
	models, labels := 0, 0
	for _, model := range caps.Host.Models {
		if model.Model != "dac" {
			continue
		}
		models++
		for _, candidate := range model.Labels {
			if candidate.Type == domainXML.Type {
				labels++
				label = strings.TrimSpace(candidate.Value)
			}
		}
	}
	parts := strings.Split(label, ":")
	if models != 1 || labels != 1 || len(parts) != 2 || !strings.HasPrefix(parts[0], "+") || !strings.HasPrefix(parts[1], "+") {
		return fmt.Errorf("unique DAC baselabel unavailable")
	}
	uid, err1 := strconv.ParseUint(strings.TrimPrefix(parts[0], "+"), 10, 32)
	gid, err2 := strconv.ParseUint(strings.TrimPrefix(parts[1], "+"), 10, 32)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 || len(original.Protected) != len(observed.Protected) {
		return fmt.Errorf("DAC baselabel or files invalid")
	}
	normalized := observed
	normalized.Protected = append([]HostShutdownFileIdentity(nil), observed.Protected...)
	changed := false
	for i := range normalized.Protected {
		old, now := original.Protected[i], observed.Protected[i]
		if old.UID == now.UID && old.GID == now.GID {
			continue
		}
		if old.UID != uint32(uid) || old.GID != uint32(gid) || now.UID != 0 || now.GID != 0 {
			return fmt.Errorf("DAC owner transition differs")
		}
		changed = true
		normalized.Protected[i].UID, normalized.Protected[i].GID = old.UID, old.GID
	}
	if !changed || !reflect.DeepEqual(normalized, original) {
		return fmt.Errorf("DAC protected identity differs")
	}
	return nil
}

// ObserveHostShutdownProof does not depend on an active project bridge.
// A prior-boot TAP is bound to its checkpoint after checking the boot transition.
func (n *ProjectNetworkRuntime) ObserveHostShutdownProof(ctx context.Context, vm domain.VmRecord, cold bool, originalTap, previousBoot string) (HostShutdownDomainProof, error) {
	var empty HostShutdownDomainProof
	if vm.SubnetID == "" {
		if n.legacyNetworkCheck == nil {
			return empty, fmt.Errorf("legacy host shutdown network authority unavailable")
		}
		if err := n.legacyNetworkCheck(); err != nil {
			return empty, err
		}
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if err := n.reader.source.GuardHost(); err != nil {
		return empty, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) == "" {
		return empty, fmt.Errorf("host boot identity unavailable")
	}
	guest, err := n.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return empty, err
	}
	defer guest.Free()
	name, err := guest.GetName()
	want := vm.LibvirtName
	if want == "" {
		want = vm.Name
	}
	if err != nil || name != want {
		return empty, fmt.Errorf("host shutdown domain name differs")
	}
	state, _, err := guest.GetState()
	if err != nil || cold && state != libvirt.DOMAIN_SHUTOFF || !cold && state != libvirt.DOMAIN_RUNNING {
		return empty, fmt.Errorf("host shutdown domain power state differs")
	}
	persistent, err := guest.IsPersistent()
	if err != nil || !persistent {
		return empty, fmt.Errorf("host shutdown persistent definition unavailable")
	}
	auto, err := guest.GetAutostart()
	if err != nil || auto {
		return empty, fmt.Errorf("host shutdown requires disabled autostart")
	}
	once, err := guest.GetAutostartOnce()
	if err != nil || once {
		return empty, fmt.Errorf("host shutdown requires disabled one-time autostart")
	}
	saved, err := guest.HasManagedSaveImage(0)
	if err != nil || saved {
		return empty, fmt.Errorf("host shutdown requires no managed save")
	}
	raw, err := guest.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	if err != nil {
		return empty, err
	}
	proof, err := hostShutdownDomainProof(vm, raw)
	if err != nil {
		return empty, err
	}
	proof.BootID = strings.TrimSpace(string(boot))
	var liveXML string
	var vpcNetwork string
	if !cold {
		liveXML, err = guest.GetXMLDesc(0)
		if err != nil {
			return empty, err
		}
		if err := hostShutdownLiveDisks(vm, raw, liveXML); err != nil {
			return empty, err
		}
		if err := hostShutdownQEMUProtectedFiles(vm, proof, raw); err != nil {
			return empty, err
		}
	}
	if vm.SubnetID == "" {
		primary, err := n.primaryProjectXML(name, raw, false)
		if err != nil {
			return empty, err
		}
		if _, err := legacyHostShutdownPort(vm, primary, false); err != nil {
			return empty, err
		}
		if cold && originalTap != "" {
			if err := validatePreviousHostShutdownTap(originalTap, previousBoot, proof.BootID); err != nil {
				return empty, err
			}
			proof.Tap = originalTap
		} else if !cold {
			primary, err := n.primaryProjectXML(name, liveXML, true)
			if err != nil {
				return empty, err
			}
			proof.Tap, err = legacyHostShutdownPort(vm, primary, true)
			if err != nil {
				return empty, err
			}
		}
	} else {
		lease, err := n.journal.ProjectVMSubnetLease(vm)
		if err != nil {
			return empty, err
		}
		vpcNetwork = lease.NetworkName
		if err := n.attachmentsForVM(vm.Name).CheckJournalVM(vm); err != nil {
			return empty, err
		}
		attachments, err := n.effectiveAttachments(vm.Name)
		if err != nil {
			return empty, err
		}
		primary, err := attachments.PrimaryXML(name, raw, false)
		if err != nil {
			return empty, err
		}
		_, network, down, err := sgPortXML(primary, vm, false)
		if err != nil || network != "network:"+lease.NetworkName || !down {
			return empty, fmt.Errorf("host shutdown persistent primary port differs")
		}
		if cold && originalTap != "" {
			if err := validatePreviousHostShutdownTap(originalTap, previousBoot, proof.BootID); err != nil {
				return empty, err
			}
			proof.Tap = originalTap
		} else if !cold {
			primary, err := attachments.PrimaryXML(name, liveXML, true)
			if err != nil {
				return empty, err
			}
			proof.Tap, err = hostShutdownVPCPort(vm, primary, vpcNetwork)
			if err != nil {
				return empty, err
			}
		}
	}
	again, err := guest.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	if err != nil || again != raw {
		return empty, fmt.Errorf("host shutdown persistent definition changed during observation")
	}
	repeated, err := hostShutdownDomainProof(vm, again)
	if err != nil || !reflectHostShutdownProofFiles(proof, repeated) {
		return empty, fmt.Errorf("host shutdown protected file identity changed during observation")
	}
	stateAgain, _, err := guest.GetState()
	if err != nil || stateAgain != state {
		return empty, fmt.Errorf("host shutdown domain power changed during observation")
	}
	autoAgain, err := guest.GetAutostart()
	if err != nil || autoAgain {
		return empty, fmt.Errorf("host shutdown autostart changed during observation")
	}
	onceAgain, err := guest.GetAutostartOnce()
	if err != nil || onceAgain {
		return empty, fmt.Errorf("host shutdown one-time autostart changed during observation")
	}
	saveAgain, err := guest.HasManagedSaveImage(0)
	if err != nil || saveAgain {
		return empty, fmt.Errorf("host shutdown managed save changed during observation")
	}
	if err := n.reader.source.GuardHost(); err != nil {
		return empty, err
	}
	if vm.SubnetID == "" {
		if err := n.legacyNetworkCheck(); err != nil {
			return empty, err
		}
	}
	if !cold {
		live, err := guest.GetXMLDesc(0)
		if err != nil {
			return empty, err
		}
		if err := hostShutdownLiveDisks(vm, raw, live); err != nil {
			return empty, err
		}
		if err := hostShutdownQEMUProtectedFiles(vm, repeated, raw); err != nil {
			return empty, err
		}
		primary, err := n.primaryProjectXML(name, live, true)
		if err != nil {
			return empty, err
		}
		var tap string
		if vm.SubnetID == "" {
			tap, err = legacyHostShutdownPort(vm, primary, true)
		} else {
			tap, err = hostShutdownVPCPort(vm, primary, vpcNetwork)
		}
		if err != nil || tap != proof.Tap {
			return empty, fmt.Errorf("host shutdown live port changed during observation")
		}
	}
	bootAgain, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || string(bootAgain) != string(boot) {
		return empty, fmt.Errorf("host boot changed during observation")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return proof, nil
}

// hostShutdownQEMUProtectedFiles binds the checkpoint paths to the inodes
// QEMU actually has open while the guest is running.
func hostShutdownQEMUProtectedFiles(vm domain.VmRecord, proof HostShutdownDomainProof, inactive string) error {
	if len(proof.Protected) == 0 {
		return nil
	}
	uuid, disks, err := provisioner.ParseDomainDisks(inactive)
	if err != nil || uuid != vm.LibvirtUUID {
		return fmt.Errorf("host shutdown disk identity differs")
	}
	attached := make(map[string]bool, len(disks))
	for _, disk := range disks {
		if disk.Device == "disk" && disk.InferredType() == "file" {
			attached[disk.File] = true
		}
	}
	files := make([]os.FileInfo, 0, len(proof.Protected))
	for _, protected := range proof.Protected {
		if !attached[protected.Path] {
			continue
		}
		info, err := os.Lstat(protected.Path)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("host shutdown protected file unavailable")
		}
		identity, ok := info.Sys().(*syscall.Stat_t)
		if !ok || uint64(identity.Dev) != protected.Device || identity.Ino != protected.Inode ||
			identity.Uid != protected.UID || identity.Gid != protected.GID || identity.Mode != protected.Mode {
			return fmt.Errorf("host shutdown protected file changed")
		}
		files = append(files, info)
	}
	if len(files) == 0 {
		return nil
	}
	if err := provisioner.VerifyQEMUDataInodes(vm, files...); err != nil {
		return fmt.Errorf("host shutdown QEMU DATA differs: %w", err)
	}
	return nil
}

// hostShutdownLiveDisks rejects live-only replacements, attachments and
// target changes before the owner checkpoints a running VM.
func hostShutdownLiveDisks(vm domain.VmRecord, inactive, live string) error {
	inactiveUUID, inactiveDisks, err := provisioner.ParseDomainDisks(inactive)
	if err != nil || inactiveUUID != vm.LibvirtUUID {
		return fmt.Errorf("host shutdown inactive disk identity differs")
	}
	liveUUID, liveDisks, err := provisioner.ParseDomainDisks(live)
	if err != nil || liveUUID != vm.LibvirtUUID || len(inactiveDisks) != len(liveDisks) {
		return fmt.Errorf("host shutdown live disk identity differs")
	}
	byTarget := make(map[string]provisioner.LiveDisk, len(inactiveDisks))
	for _, disk := range inactiveDisks {
		if _, exists := byTarget[disk.Target]; exists {
			return fmt.Errorf("host shutdown inactive disk target is ambiguous")
		}
		byTarget[disk.Target] = disk
	}
	for _, disk := range liveDisks {
		original, exists := byTarget[disk.Target]
		if !exists || original != disk {
			return fmt.Errorf("host shutdown live disk differs from persistent definition")
		}
		delete(byTarget, disk.Target)
	}
	return nil
}

func hostShutdownVPCPort(vm domain.VmRecord, raw, network string) (string, error) {
	tap, observedNetwork, down, err := sgPortXML(raw, vm, true)
	if err != nil || network == "" || observedNetwork != "network:"+network || down {
		return "", fmt.Errorf("host shutdown live VPC port differs")
	}
	return tap, nil
}

// A TAP name can be reused after a host reboot. The old kernel and its network
// namespace no longer exist, so the checkpoint boot ID identifies the old TAP.
func validatePreviousHostShutdownTap(tap, previousBoot, currentBoot string) error {
	previous, previousErr := executor.ParseAllowHostMutateUUID(previousBoot)
	current, currentErr := executor.ParseAllowHostMutateUUID(currentBoot)
	if !sgTapName.MatchString(tap) || tap == "lo" || previousErr != nil || currentErr != nil ||
		previous == "00000000-0000-0000-0000-000000000000" || current == "00000000-0000-0000-0000-000000000000" || previous == current {
		return fmt.Errorf("original host shutdown TAP requires a confirmed host boot transition")
	}
	return nil
}

func reflectHostShutdownProofFiles(a, b HostShutdownDomainProof) bool {
	if a.VMID != b.VMID || a.UUID != b.UUID || a.XMLSHA256 != b.XMLSHA256 || len(a.Protected) != len(b.Protected) {
		return false
	}
	for i := range a.Protected {
		if a.Protected[i] != b.Protected[i] {
			return false
		}
	}
	return true
}

// hostShutdownDomainProof validates recorded protected file identities against
// the exact inactive definition. It never reads or hashes guest DATA bytes.
func hostShutdownDomainProof(vm domain.VmRecord, inactive string) (HostShutdownDomainProof, error) {
	var proof HostShutdownDomainProof
	if vm.VmID == "" || vm.LibvirtUUID == "" {
		return proof, fmt.Errorf("host shutdown VM identity unavailable")
	}
	var identity struct {
		Name string `xml:"name"`
	}
	wantName := vm.LibvirtName
	if wantName == "" {
		wantName = vm.Name
	}
	if err := xml.Unmarshal([]byte(inactive), &identity); err != nil || wantName == "" || identity.Name != wantName {
		return proof, fmt.Errorf("host shutdown domain name differs")
	}
	uuid, disks, err := provisioner.ParseDomainDisks(inactive)
	if err != nil || uuid != vm.LibvirtUUID {
		return proof, fmt.Errorf("host shutdown disk XML identity differs")
	}
	hash := sha256.Sum256([]byte(inactive))
	proof.VMID, proof.UUID, proof.XMLSHA256 = vm.VmID, uuid, fmt.Sprintf("%x", hash)
	seen := make(map[string]bool)
	paths := make(map[string]bool)
	primaryDATA := 0
	for _, volume := range vm.Volumes {
		if !policy.IsRetirementData(volume.Kind) && !volume.DataProtected {
			continue
		}
		if volume.VolumeID == "" || seen[volume.VolumeID] || volume.Path == "" || !filepath.IsAbs(volume.Path) || filepath.Clean(volume.Path) != volume.Path || paths[volume.Path] || (volume.OwnerVmID != "" && volume.OwnerVmID != vm.VmID) {
			return HostShutdownDomainProof{}, fmt.Errorf("protected volume identity differs")
		}
		seen[volume.VolumeID], paths[volume.Path] = true, true
		if volume.Kind == "data" {
			primaryDATA++
			matches := 0
			for _, disk := range disks {
				if disk.Device == "disk" && disk.InferredType() == "file" && disk.File == volume.Path {
					matches++
				}
			}
			if matches != 1 {
				return HostShutdownDomainProof{}, fmt.Errorf("protected DATA source differs from inactive XML")
			}
		}
		resolved, err := filepath.EvalSymlinks(volume.Path)
		if err != nil || resolved != volume.Path {
			return HostShutdownDomainProof{}, fmt.Errorf("protected file path is not canonical")
		}
		file, err := os.OpenFile(volume.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return HostShutdownDomainProof{}, fmt.Errorf("protected file cannot be opened: %w", err)
		}
		identity, err := hostShutdownFileIdentity(file, volume.VolumeID)
		closeErr := file.Close()
		if err != nil {
			return HostShutdownDomainProof{}, err
		}
		if closeErr != nil {
			return HostShutdownDomainProof{}, closeErr
		}
		proof.Protected = append(proof.Protected, identity)
	}
	if vm.DataProtected && primaryDATA == 0 {
		return HostShutdownDomainProof{}, fmt.Errorf("protected VM has no recorded DATA source")
	}
	sort.Slice(proof.Protected, func(i, j int) bool { return proof.Protected[i].VolumeID < proof.Protected[j].VolumeID })
	return proof, nil
}

func hostShutdownFileIdentity(file *os.File, volumeID string) (HostShutdownFileIdentity, error) {
	var id HostShutdownFileIdentity
	fd := int(file.Fd())
	var stat unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Ino == 0 || unix.Fstatfs(fd, &fs) != nil {
		return id, fmt.Errorf("protected file identity unavailable")
	}
	id = HostShutdownFileIdentity{
		VolumeID: volumeID, Path: file.Name(), Device: uint64(stat.Dev),
		Inode: stat.Ino, UID: stat.Uid, GID: stat.Gid, Mode: stat.Mode,
	}
	const zfsSuperMagic = 0x2fc12fc1
	if fs.Type != zfsSuperMagic {
		return id, nil
	}
	// Bind the dataset lookup to the opened file, including its live device.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/findmnt", "-rn", "--target", "/proc/self/fd/3", "-o", "SOURCE,FSTYPE,FSROOT,MAJ:MIN")
	cmd.ExtraFiles = []*os.File{file}
	out, err := cmd.Output()
	fields := strings.Fields(string(out))
	device := fmt.Sprintf("%d:%d", unix.Major(id.Device), unix.Minor(id.Device))
	if err != nil || len(fields) != 4 || fields[1] != "zfs" || fields[2] != "/" || fields[3] != device {
		return id, fmt.Errorf("protected ZFS mount differs from open file")
	}
	dataset := fields[0]
	pool, _, _ := strings.Cut(dataset, "/")
	if pool == "" || strings.HasPrefix(pool, "-") || strings.ContainsAny(dataset, "@#\\") {
		return id, fmt.Errorf("invalid protected ZFS dataset")
	}
	guid := func(binary, name string) (uint64, error) {
		raw, err := exec.CommandContext(ctx, binary, "get", "-Hp", "-o", "value", "guid", name).Output()
		value, parseErr := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || parseErr != nil || value == 0 {
			return 0, fmt.Errorf("protected ZFS GUID unavailable for %s", name)
		}
		return value, nil
	}
	id.ZFSPoolGUID, err = guid("/usr/sbin/zpool", pool)
	if err != nil {
		return id, err
	}
	id.ZFSDatasetGUID, err = guid("/usr/sbin/zfs", dataset)
	return id, err
}
