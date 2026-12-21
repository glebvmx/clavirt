//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	"github.com/glebvmx/clavirt/internal/vpc"
	"libvirt.org/go/libvirt"
)

type projectPort struct {
	vpcID string
	vm    domain.VmRecord
	link  securitygroup.LinkSnapshot
}

func (n *ProjectNetworkRuntime) projectPort(ctx context.Context, vm domain.VmRecord, subnet store.ProjectNetwork) (projectPort, error) {
	var result projectPort
	if err := n.attachmentsForVM(vm.Name).CheckJournalVM(vm); err != nil {
		return result, err
	}
	if n.lease == nil || subnet.ID != vm.SubnetID || vm.LibvirtUUID == "" || vm.Version < 1 || vm.NodeID != "" && vm.NodeID != n.reader.nodeID {
		return result, fmt.Errorf("missing local project VM/subnet authority")
	}
	lease, err := n.journal.ProjectVMSubnetLease(vm)
	if err != nil {
		return result, err
	}
	d, err := desiredProjectSubnet(n.profile.Authority(), subnet)
	if err != nil {
		return result, err
	}
	var observation sgDomainObservation
	bound, err := n.reader.readPortIdentity(ctx, vm, false, &observation)
	if err != nil {
		return result, err
	}
	link, err := sgBoundLink(vm, bound, observation)
	if err != nil {
		return result, err
	}
	if err := checkProjectTap(link, observation.LiveXML, d, lease); err != nil {
		return result, err
	}
	return projectPort{vpcID: subnet.VPCID, vm: vm, link: link}, nil
}

func checkProjectTap(link securitygroup.LinkSnapshot, live string, d projectSubnetDefinition, lease store.ProjectSubnetLease) error {
	b := link.Binding
	if b.Network != "network:"+d.name || b.MAC != lease.MAC || b.IPv4 != lease.IPv4 || link.RuntimePortID == "" {
		return fmt.Errorf("project TAP source or reservation differs")
	}
	root, err := parseCopyNetworkXML(live)
	if err != nil {
		return err
	}
	iface, err := copyNetworkNIC(&root)
	if err != nil {
		return err
	}
	source, err := iface.one("source")
	if err != nil || source.attr("bridge") != d.bridge {
		return fmt.Errorf("project TAP bridge differs in live XML")
	}
	netRoot := "/sys/class/net"
	master, masterErr := os.Stat(filepath.Join(netRoot, b.Device, "master"))
	bridge, bridgeErr := os.Stat(filepath.Join(netRoot, d.bridge))
	tap, tapErr := net.InterfaceByName(b.Device)
	if masterErr != nil || bridgeErr != nil || tapErr != nil || !os.SameFile(master, bridge) || tap.Index != b.IfIndex {
		return fmt.Errorf("live TAP is not attached to its exact project bridge")
	}
	return nil
}

func (n *ProjectNetworkRuntime) projectPorts(ctx context.Context, networks []store.ProjectNetwork, transitionID string, active bool) ([]projectPort, error) {
	subnets := make(map[string]store.ProjectNetwork)
	for _, item := range networks {
		if item.VPCID != "" {
			subnets[item.ID] = item
		}
	}
	vms, err := n.journal.ListVMs()
	if err != nil {
		return nil, err
	}
	var ports []projectPort
	for _, vm := range vms {
		if vm.SubnetID == "" {
			continue
		}
		state := vm.State == domain.VmActive
		if vm.VmID == transitionID {
			state = active
		} else if !state {
			native, err := n.reader.source.Domain(vm.LibvirtUUID)
			if !observedProjectPortAbsent(vm, native, err) {
				return nil, fmt.Errorf("inspect the original subnet VM power outcome before changing policy")
			}
		}
		if state {
			port, err := n.projectPort(ctx, vm, subnets[vm.SubnetID])
			if err != nil {
				return nil, err
			}
			ports = append(ports, port)
		}
	}
	return ports, nil
}

func observedProjectPortAbsent(vm domain.VmRecord, native sgDomainObservation, err error) bool {
	if vm.State == domain.VmDestroyed {
		// A completed GC keeps the subnet and VM identity in the journal.
		return vm.LibvirtUUID != "" && isNoDomain(err)
	}
	// An interrupted start must be reconciled before another effect.
	return err == nil && native.Shutoff && native.UUID == vm.LibvirtUUID && native.Name == vm.Name
}

func projectPolicySnapshots(projectID string, networks []store.ProjectNetwork, ports []projectPort) ([]vpc.PolicySnapshot, error) {
	snapshots := make([]vpc.PolicySnapshot, 0)
	index := make(map[string]int)
	members := make(map[[2]string][]string)
	for _, network := range networks {
		if network.VPCID != "" {
			continue
		}
		index[network.ID] = len(snapshots)
		snapshot := vpc.PolicySnapshot{ProjectID: projectID, VPCID: network.ID}
		if config := network.SecurityGroups; config != nil {
			snapshot.Groups = config.Groups
			for _, member := range config.Members {
				members[[2]string{network.ID, member.VMID}] = member.Groups
			}
		}
		if err := vpc.AddPeerGroups(&snapshot, network.EgressResources, members); err != nil {
			return nil, err
		}
		snapshots = append(snapshots, snapshot)
	}
	for _, port := range ports {
		i, found := index[port.vpcID]
		if !found {
			return nil, fmt.Errorf("project port has no VPC policy scope")
		}
		b := port.link.Binding
		snapshots[i].Ports = append(snapshots[i].Ports, securitygroup.Port{
			ID: b.VMID, Device: b.Device, MAC: b.MAC, IPv4: b.IPv4, Groups: members[[2]string{port.vpcID, b.VMID}],
		})
	}
	return snapshots, nil
}

func (n *ProjectNetworkRuntime) CheckProjectPower(ctx context.Context, vm domain.VmRecord, start bool) error {
	if err := n.attachmentsForVM(vm.Name).CheckJournalVM(vm); err != nil {
		return err
	}
	if n.lease == nil {
		return fmt.Errorf("project network lease required")
	}
	if err := n.journal.CheckProjectNetworkIdle(); err != nil {
		return err
	}
	if start && vm.State != domain.VmStopped || !start && vm.State != domain.VmActive {
		return fmt.Errorf("project power preimage differs from the requested transition")
	}
	if start {
		if err := checkProjectDiskTraversal(n.profile.StorageRoot, vm); err != nil {
			return err
		}
	}
	if !start {
		if handled, err := n.observeColdSubnetStop(ctx, vm); handled {
			return err
		}
		before, _, device, err := n.detachedManagedPrimary(ctx, vm)
		if err != nil {
			return err
		}
		if device != "" {
			return n.lease.VerifyDetachedProjectPort(ctx, before, device)
		}
	}
	return n.ObserveProjectPower(ctx, vm, !start)
}

// The owner directory can be inaccessible even when root can inspect the
// image. Check the Debian QEMU identity before libvirt starts a managed guest.
// Libvirt handles dynamic ownership of the file itself on the start path.
func checkProjectDiskTraversal(root string, vm domain.VmRecord) error {
	for _, v := range vm.Volumes {
		if v.Kind != "data" || v.VolumeID != "data-1" || !v.DataProtected ||
			v.Path != filepath.Join(root, vm.Name, "data", "data.qcow2") {
			continue
		}
		if !filepath.IsAbs(root) || filepath.Base(vm.Name) != vm.Name || vm.Name == "." ||
			vm.Name == ".." || v.OwnerVmID != vm.VmID {
			return fmt.Errorf("unexpected managed DATA identity")
		}
		for _, dir := range []string{root, filepath.Join(root, vm.Name), filepath.Dir(v.Path)} {
			info, err := os.Lstat(dir)
			if err != nil || !info.IsDir() {
				return fmt.Errorf("managed DATA directory unavailable")
			}
			stat := info.Sys().(*syscall.Stat_t)
			if !qemuCanTraverse(info.Mode(), stat.Uid, stat.Gid) {
				return fmt.Errorf("managed DATA path is not traversable by libvirt-qemu")
			}
		}
	}
	return nil
}

func qemuCanTraverse(mode os.FileMode, uid, gid uint32) bool {
	if uid == 64055 {
		return mode&0o100 != 0
	}
	if gid == 64055 {
		return mode&0o010 != 0
	}
	return mode&0o001 != 0
}

// Resume a synchronous libvirt Create failure only after checking the original
// error, the repaired dependency, the failed shutoff and the closed port.
func (n *ProjectNetworkRuntime) CheckFailedProjectStart(ctx context.Context, vm domain.VmRecord, originalError string) error {
	if err := n.CheckProjectPower(ctx, vm, true); err != nil {
		return err
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	subnet, err := desiredProjectSubnet(n.profile.Authority(), projectSubnetByID(networks, vm.SubnetID))
	if err != nil {
		return err
	}
	const macState = "/var/lib/libvirt/dnsmasq"
	file := filepath.Join(macState, subnet.bridge+".macs.new")
	failure := libvirt.Error{Code: libvirt.ERR_SYSTEM_ERROR, Domain: libvirt.FROM_NONE,
		Message: fmt.Sprintf("Failed to create file '%s': No such file or directory", file)}
	guest, err := n.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return err
	}
	defer guest.Free()
	state, reason, err := guest.GetState()
	if err != nil || state != libvirt.DOMAIN_SHUTOFF || libvirt.DomainShutoffReason(reason) != libvirt.DOMAIN_SHUTOFF_FAILED {
		return fmt.Errorf("original libvirt failed shutoff is unconfirmed")
	}
	if originalError != "libvirt: "+failure.Error() {
		return checkFailedProjectBackingStart(ctx, vm, originalError)
	}
	info, err := os.Lstat(macState)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
		return fmt.Errorf("libvirt MAC state directory is unavailable")
	}
	if identity, ok := info.Sys().(*syscall.Stat_t); !ok || identity.Uid != 0 || identity.Gid != 0 {
		return fmt.Errorf("libvirt MAC state directory ownership differs")
	}
	return nil
}

var backingStartCredentials = regexp.MustCompile(`\(as uid:[0-9]+, gid:[0-9]+\): Permission denied`)

func checkFailedProjectBackingStart(ctx context.Context, vm domain.VmRecord, originalError string) error {
	root, digest, overlay, err := projectBackingStartPaths(vm, originalError)
	if err != nil {
		return err
	}
	base := filepath.Join(root, "base", "sha256", digest, "image.qcow2")
	info, err := os.Lstat(filepath.Dir(base))
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return fmt.Errorf("CAS digest directory is unavailable")
	}
	image, err := importvm.ProbeImage(ctx, overlay, "qcow2")
	if err != nil || image.BackingFilename != base || image.BackingFormat != "qcow2" {
		return fmt.Errorf("active overlay backing differs from the original CAS image")
	}
	if path, ok := failedProjectDataPath(vm, root, originalError); ok {
		if err := verifyRepairedDataAccess(ctx, root, path); err != nil {
			return err
		}
	}
	return (&provisioner.LibvirtDisposable{SSDRoot: root}).AssertOverlaySize(digest, vm.DiskGB)
}

func projectBackingStartPaths(vm domain.VmRecord, originalError string) (root, digest, overlay string, err error) {
	for _, generation := range vm.Generations {
		if generation.Active && generation.GenerationID == vm.ActiveGenerationID {
			digest = strings.TrimPrefix(generation.ImageDigest, "sha256:")
		}
	}
	for _, volume := range vm.Volumes {
		if volume.Kind == "generation" && volume.OwnerVmID == vm.VmID && volume.VolumeID == vm.ActiveGenerationID+"-os" {
			overlay = volume.Path
		}
	}
	memberPath := filepath.Join(vm.Name, "generations", vm.ActiveGenerationID, "os.qcow2")
	root, found := strings.CutSuffix(overlay, string(filepath.Separator)+memberPath)
	if _, err := hex.DecodeString(digest); err != nil || len(digest) != 64 || !found || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", "", "", fmt.Errorf("missing original managed overlay and CAS identity")
	}
	base := filepath.Join(root, "base", "sha256", digest, "image.qcow2")
	creds := backingStartCredentials.FindString(originalError)
	failure := libvirt.Error{Code: libvirt.ERR_SYSTEM_ERROR, Domain: libvirt.FROM_STORAGE,
		Message: fmt.Sprintf("Cannot access backing file '%s' of storage file '%s' %s", base, overlay, creds)}
	_, dataFailure := failedProjectDataPath(vm, root, originalError)
	if !dataFailure && (creds == "" || originalError != "libvirt: "+failure.Error()) {
		return "", "", "", fmt.Errorf("missing original CAS backing access failure")
	}
	return root, digest, overlay, nil
}

// Only the single protected disk of the original managed generation qualifies.
// A different disk, uid/gid, libvirt domain or error must stay blocked.
func failedProjectDataPath(vm domain.VmRecord, root, originalError string) (string, bool) {
	if !vm.DataProtected || vm.VmID == "" || vm.Name == "" || filepath.Base(vm.Name) != vm.Name || vm.Name == "." || vm.Name == ".." {
		return "", false
	}
	path := filepath.Join(root, vm.Name, "data", "data.qcow2")
	count := 0
	for _, v := range vm.Volumes {
		if v.Kind != "data" {
			continue
		}
		count++
		if v.VolumeID != "data-1" || !v.DataProtected || v.OwnerVmID != vm.VmID || v.Path != path {
			return "", false
		}
	}
	failure := libvirt.Error{Code: libvirt.ERR_SYSTEM_ERROR, Domain: libvirt.FROM_STORAGE,
		Message: fmt.Sprintf("Cannot access storage file '%s' (as uid:64055, gid:64055): Permission denied", path)}
	return path, count == 1 && originalError == "libvirt: "+failure.Error()
}

func verifyRepairedDataAccess(ctx context.Context, root, path string) error {
	account, err := user.Lookup("libvirt-qemu")
	if err != nil || account.Uid != "64055" {
		return fmt.Errorf("unexpected QEMU user")
	}
	group, err := user.LookupGroup("libvirt-qemu")
	if err != nil || group.Gid != "64055" {
		return fmt.Errorf("unexpected QEMU group")
	}
	for _, dir := range []string{root, filepath.Dir(filepath.Dir(path)), filepath.Dir(path), filepath.Join(root, "private")} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return fmt.Errorf("unverified project DATA ancestry")
		}
		mode := os.FileMode(0o755)
		if dir == root {
			mode = 0o710
			if info.Sys().(*syscall.Stat_t).Gid != 64055 {
				return fmt.Errorf("project traversal group differs")
			}
		} else if dir == filepath.Join(root, "private") {
			mode = 0o700
		}
		if info.Mode().Perm() != mode {
			return fmt.Errorf("unexpected project DATA directory permissions")
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 ||
		info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return fmt.Errorf("unverified project DATA disk")
	}
	data, err := importvm.ProbeImage(ctx, path, "qcow2")
	if err != nil || data.BackingFilename != "" || data.VirtualSize <= 0 {
		return fmt.Errorf("standalone DATA disk required")
	}
	return nil
}

// CheckClosedProjectStop verifies that the original stop retired the only
// guest uplink and its policy. It makes no change to the running VM.
func (n *ProjectNetworkRuntime) CheckClosedProjectStop(ctx context.Context, vm domain.VmRecord) error {
	if n.lease == nil || n.attachmentsForVM(vm.Name) != nil {
		return fmt.Errorf("closed stop recovery requires the single managed VPC port")
	}
	if err := n.journal.CheckProjectNetworkIdle(); err != nil {
		return err
	}
	lease, err := n.journal.ProjectVMSubnetLease(vm)
	if err != nil {
		return err
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	if err := n.validateProjectSubnet(networks, lease); err != nil {
		return err
	}
	port, err := n.projectPort(ctx, vm, projectSubnetByID(networks, vm.SubnetID))
	if err != nil {
		return err
	}
	if !port.link.Binding.LinkDown {
		return fmt.Errorf("original project TAP is not closed")
	}
	ports, err := n.projectPorts(ctx, networks, vm.VmID, false)
	if err != nil {
		return err
	}
	expected, err := n.firewallView(networks, ports)
	if err != nil {
		return err
	}
	return n.verifyFirewall(ctx, expected)
}

// detachedManagedPrimary admits an already powered-off original primary to
// the ordinary Stop intent using the last successful start's exact TAP.
func (n *ProjectNetworkRuntime) detachedManagedPrimary(ctx context.Context, vm domain.VmRecord) (securitygroup.ProjectDataplane, securitygroup.ProjectDataplane, string, error) {
	var before, after securitygroup.ProjectDataplane
	if !n.postgresql || !vm.DataProtected || vm.State != domain.VmActive {
		return before, after, "", nil
	}
	native, err := n.reader.source.Domain(vm.LibvirtUUID)
	if err != nil || !native.Shutoff {
		return before, after, "", nil
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return before, after, "", err
	}
	subnet := projectSubnetByID(networks, vm.SubnetID)
	var managedPrimary bool
	for _, network := range networks {
		for _, cluster := range network.PostgreSQL {
			if cluster.ManagedOperationID != "" && cluster.Spec.PrimaryVMID == vm.VmID &&
				cluster.Spec.DBSubnetID == subnet.ID && cluster.Spec.VPCID == subnet.VPCID &&
				cluster.PrimaryIP.String() == vm.IP {
				managedPrimary = true
			}
		}
	}
	if !managedPrimary {
		return before, after, "", nil
	}
	if err := n.reader.source.GuardHost(); err != nil {
		return before, after, "", err
	}
	lease, err := n.journal.ProjectVMSubnetLease(vm)
	if err != nil {
		return before, after, "", err
	}
	if err := n.validateProjectSubnet(networks, lease); err != nil {
		return before, after, "", err
	}
	if err := n.confirmClosedProjectPort(lease, vm.LibvirtUUID); err != nil {
		return before, after, "", err
	}
	device, err := n.journal.LastProjectPortStart(vm)
	if err != nil {
		return before, after, "", fmt.Errorf("last managed primary TAP is unconfirmed: %w", err)
	}
	if device == "." || device == ".." || filepath.Base(device) != device {
		return before, after, "", fmt.Errorf("last managed primary TAP name differs")
	}
	if _, err := os.Lstat(filepath.Join("/sys/class/net", device)); !os.IsNotExist(err) {
		return before, after, "", fmt.Errorf("last managed primary TAP must be absent")
	}
	ports, err := n.projectPorts(ctx, networks, vm.VmID, false)
	if err != nil {
		return before, after, "", err
	}
	after, err = n.firewallView(networks, ports)
	if err != nil {
		return before, after, "", err
	}
	old := projectPort{vm: vm, vpcID: subnet.VPCID, link: securitygroup.LinkSnapshot{
		Binding: securitygroup.Binding{VMID: vm.VmID, Device: device, MAC: vm.Mac, IPv4: vm.IP},
	}}
	before, err = n.firewallView(networks, append(ports, old))
	return before, after, device, err
}

// ConfigureProjectPort opens a running closed TAP only after both exact
// firewall tables are installed. Stop closes the TAP before retiring its rules.
func (n *ProjectNetworkRuntime) ConfigureProjectPort(ctx context.Context, vm domain.VmRecord, open bool) error {
	if n.lease == nil {
		return fmt.Errorf("project network lease required")
	}
	if !open {
		if handled, err := n.observeColdSubnetStop(ctx, vm); handled {
			return err
		}
		before, after, device, err := n.detachedManagedPrimary(ctx, vm)
		if err != nil {
			return err
		}
		if device != "" {
			return n.lease.ReplaceDetachedProjectPort(ctx, before, after, device)
		}
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	ports, err := n.projectPorts(ctx, networks, vm.VmID, true)
	if err != nil {
		return err
	}
	with, err := n.firewallView(networks, ports)
	if err != nil {
		return err
	}
	withoutVM := make([]projectPort, 0, len(ports))
	var target projectPort
	for _, port := range ports {
		if port.vm.VmID == vm.VmID {
			target = port
		} else {
			withoutVM = append(withoutVM, port)
		}
	}
	if target.vm.VmID == "" || target.link.Binding.LinkDown != open {
		return fmt.Errorf("project live TAP preimage differs")
	}
	without, err := n.firewallView(networks, withoutVM)
	if err != nil {
		return err
	}
	subnet := projectSubnetByID(networks, vm.SubnetID)
	if open {
		if n.postgresql {
			if err := n.journal.RecordProjectPortStart(vm, target.link.Binding.Device); err != nil {
				return err
			}
		}
		if err := n.lease.Replace(ctx, without, with); err != nil {
			return err
		}
		return n.changeProjectLink(ctx, vm, subnet, target.link, false, with)
	}
	if err := n.changeProjectLink(ctx, vm, subnet, target.link, true, with); err != nil {
		return err
	}
	return n.lease.Replace(ctx, with, without)
}

func (n *ProjectNetworkRuntime) changeProjectLink(ctx context.Context, vm domain.VmRecord, subnet store.ProjectNetwork, before securitygroup.LinkSnapshot, down bool, expected securitygroup.ProjectDataplane) error {
	return n.changeProjectLinkWithAck(ctx, vm, subnet, before, down, expected, nil)
}

func (n *ProjectNetworkRuntime) changeProjectLinkWithAck(ctx context.Context, vm domain.VmRecord, subnet store.ProjectNetwork, before securitygroup.LinkSnapshot, down bool, expected securitygroup.ProjectDataplane, acknowledge func() error) error {
	if err := n.verifyFirewall(ctx, expected); err != nil {
		return err
	}
	current, err := n.projectPort(ctx, vm, subnet)
	if err != nil || before != current.link {
		return fmt.Errorf("project live TAP preimage changed: %v", err)
	}
	d, err := n.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return err
	}
	defer d.Free()
	raw, err := d.GetXMLDesc(0)
	if err != nil {
		return err
	}
	raw, err = n.primaryProjectXML(vm.Name, raw, true)
	if err != nil {
		return err
	}
	fragment, err := sgLinkFragment(raw, vm, before, down)
	if err != nil {
		return err
	}
	if err := d.UpdateDeviceFlags(fragment, libvirt.DOMAIN_DEVICE_MODIFY_LIVE); err != nil {
		return err
	}
	if acknowledge != nil {
		if err := acknowledge(); err != nil {
			return err
		}
	}
	observed, err := n.projectPort(ctx, vm, subnet)
	if err != nil || !observed.link.Matches(before, down) {
		return fmt.Errorf("project live TAP postimage differs: %v", err)
	}
	return n.verifyFirewall(ctx, expected)
}

func (n *ProjectNetworkRuntime) ObserveProjectPower(ctx context.Context, vm domain.VmRecord, running bool) error {
	if !running {
		if handled, err := n.observeColdSubnetStop(ctx, vm); handled {
			return err
		}
	}
	if err := n.attachmentsForVM(vm.Name).CheckJournalVM(vm); err != nil {
		return err
	}
	if n.lease == nil {
		return fmt.Errorf("project network lease required")
	}
	lease, err := n.journal.ProjectVMSubnetLease(vm)
	if err != nil {
		return err
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	if err := n.validateProjectSubnet(networks, lease); err != nil {
		return err
	}
	if !running {
		if err := n.confirmClosedProjectPort(lease, vm.LibvirtUUID); err != nil {
			return err
		}
	}
	ports, err := n.projectPorts(ctx, networks, vm.VmID, running)
	if err != nil {
		return err
	}
	if running {
		open := false
		for _, port := range ports {
			if port.vm.VmID == vm.VmID {
				open = !port.link.Binding.LinkDown
			}
		}
		if !open {
			return fmt.Errorf("project live TAP must be verified open")
		}
	}
	expected, err := n.firewallView(networks, ports)
	if err != nil {
		return err
	}
	return n.verifyFirewall(ctx, expected)
}

// ObserveProjectRetirement admits an already closed port on its exact parked
// subnet without activating the bridge or changing any firewall rules.
func (n *ProjectNetworkRuntime) ObserveProjectRetirement(ctx context.Context, vm domain.VmRecord) error {
	return n.observeClosedProjectPort(ctx, vm, false)
}

func (n *ProjectNetworkRuntime) observeClosedProjectPort(ctx context.Context, vm domain.VmRecord, parkedOnly bool) error {
	if n.lease == nil {
		return fmt.Errorf("project network lease required")
	}
	lease, err := n.journal.ProjectVMSubnetLease(vm)
	if err != nil {
		return err
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	definition, err := desiredProjectSubnet(n.profile.Authority(), projectSubnetByID(networks, lease.SubnetID))
	if err != nil || lease.NetworkName != definition.name {
		return fmt.Errorf("retirement requires the exact owned project subnet")
	}
	network, active, err := n.backend.ownedProjectSubnet(definition)
	if err != nil || network == nil {
		return fmt.Errorf("retirement ownership of the native subnet is unavailable: %v", err)
	}
	defer network.Free()
	if active {
		if parkedOnly {
			return fmt.Errorf("cold stop requires the original parked subnet")
		}
		return n.ObserveProjectPower(ctx, vm, false)
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, device := range interfaces {
		if device.Name == definition.bridge {
			return fmt.Errorf("parked project subnet still has a native bridge")
		}
	}
	if err := n.confirmClosedProjectPort(lease, vm.LibvirtUUID); err != nil {
		return err
	}
	return n.verifyFirewall(ctx, securitygroup.ProjectDataplane{})
}

func projectSubnetByID(networks []store.ProjectNetwork, id string) store.ProjectNetwork {
	for _, network := range networks {
		if network.ID == id {
			return network
		}
	}
	return store.ProjectNetwork{}
}

// CheckProjectSubnetPeer extends the existing project/LAN inventory guard.
// Only devices backed by this project's successful reservation are admitted.
func (n *ProjectNetworkRuntime) CheckProjectSubnetPeer(name, uuid, network, bridge, mac string) error {
	return n.checkProjectSubnetPeer(name, uuid, network, bridge, mac, false)
}

// CheckProjectSubnetBootPeer verifies an inactive definition before the root
// owner's cold initialization. Admission to normal writes still requires an
// active subnet with its exact gateway.
func (n *ProjectNetworkRuntime) CheckProjectSubnetBootPeer(name, uuid, network, bridge, mac string) error {
	return n.checkProjectSubnetPeer(name, uuid, network, bridge, mac, true)
}

func (n *ProjectNetworkRuntime) checkProjectSubnetPeer(name, uuid, network, bridge, mac string, allowInactive bool) error {
	if err := n.reader.source.GuardHost(); err != nil {
		return err
	}
	vms, err := n.journal.ListVMs()
	if err != nil {
		return err
	}
	for _, vm := range vms {
		if vm.Name != name || vm.LibvirtUUID != uuid || vm.SubnetID == "" || vm.NetworkName != network || vm.Mac != mac {
			continue
		}
		lease, err := n.journal.ProjectVMSubnetLease(vm)
		if err != nil {
			return err
		}
		networks, err := n.journal.ProjectNetworks()
		if err != nil {
			return err
		}
		def, err := desiredProjectSubnet(n.profile.Authority(), projectSubnetByID(networks, lease.SubnetID))
		if err != nil || bridge != "" && bridge != def.bridge {
			return fmt.Errorf("project subnet peer bridge differs: %v", err)
		}
		return n.checkProjectSubnetLease(networks, lease, allowInactive)
	}
	return fmt.Errorf("project subnet peer has no matching persisted VM")
}
