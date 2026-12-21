//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	"github.com/glebvmx/clavirt/internal/vpc"
	"libvirt.org/go/libvirt"
)

type ProjectNetworkRuntime struct {
	StageGuestSSHImage string
	AdminSSHUID        uint32
	WithdrawSSH        bool
	coldSubnetStop     *ColdSubnetStop
	backend            *Backend
	journal            *store.Store
	kernel             *securitygroup.Kernel
	profile            store.ProjectPolicy
	reader             sgPortReader
	attachments        *provisioner.ProjectAttachments
	vmAttachments      map[string]*provisioner.ProjectAttachments
	vmAttachmentView   func(string) (*provisioner.ProjectAttachments, error)
	attachmentView     func() (*provisioner.ProjectAttachments, error)
	legacyNetworkCheck func() error

	albLAN                  *ProjectALBLAN
	albPeer                 *vpc.ALBPeer
	albHTTPPeers            []vpc.ALBPeer
	servicePeers            []vpc.ServicePeer
	gatewayServices         []vpc.GatewayService
	previousGatewayServices *[]vpc.GatewayService
	retiringPeers           *RetiringPeers
	postgresql              bool
	postgresqlBackup        netip.Addr
	external                vpc.EgressProfile
	egressUplink            string
	protected               []netip.Prefix
	writerOnce              sync.Once
	writer                  chan struct{}
	lease                   *securitygroup.ProjectRouteLease
}

var _ executor.ProjectSubnetPowerBackend = (*ProjectNetworkRuntime)(nil)

func (n *ProjectNetworkRuntime) ConfigureServicePeers(peers []vpc.ServicePeer) error {
	if err := vpc.ValidateServicePeers(n.profile.Authority(), peers); err != nil {
		return err
	}
	n.servicePeers = append([]vpc.ServicePeer(nil), peers...)
	return nil
}

func (n *ProjectNetworkRuntime) ConfigureGatewayServices(services []vpc.GatewayService, previous *[]vpc.GatewayService) error {
	if err := vpc.ValidateGatewayServices(n.profile.Authority(), services); err != nil {
		return err
	}
	if previous != nil {
		if err := vpc.ValidateGatewayServices(n.profile.Authority(), *previous); err != nil {
			return err
		}
		if !singleHostSSHChange(*previous, services) && !singleGatewayDNSChange(*previous, services) &&
			!singleDeploySSHChange(*previous, services, n.AdminSSHUID) && !singleVaultChange(*previous, services) {
			return fmt.Errorf("gateway service transition requires one SSH, DNS or Stage Vault binding change")
		}
		copied := slices.Clone(*previous)
		n.previousGatewayServices = &copied
	}
	n.gatewayServices = slices.Clone(services)
	return nil
}

// Both profiles have already passed ValidateGatewayServices.
func singleVaultChange(before, after []vpc.GatewayService) bool {
	if len(before) > len(after) {
		before, after = after, before
	}
	return len(after) == len(before)+1 && slices.Equal(before, after[:len(before)]) && after[len(before)].VaultLink != ""
}

func singleHostSSHChange(before, after []vpc.GatewayService) bool {
	if len(before) > len(after) {
		before, after = after, before
	}
	return len(after) == len(before)+1 && slices.Equal(before, after[:len(before)]) && after[len(before)].SSHHostUID != 0
}

// ApplyProjectSSH independently keeps owner access to a live TAP. Allow
// handing just one existing SSH service to the deploy account or back.
// Never change its client, group, port, or position in the owner profile.
func singleDeploySSHChange(before, after []vpc.GatewayService, adminUID uint32) bool {
	return false
}

func singleGatewayDNSChange(before, after []vpc.GatewayService) bool {
	if len(before) > len(after) {
		before, after = after, before
	}
	if len(after) != len(before)+1 || !slices.Equal(before, after[:len(before)]) {
		return false
	}
	pin := after[len(before)]
	return pin.Port == 53 && pin.SSHHostUID == 0
}

// NewProjectNetworkRuntime only binds authority. The existing daemon owns
// this project's journal lock for its lifetime.
func NewProjectNetworkRuntime(b *Backend, journal *store.Store, profile store.ProjectPolicy, kernel *securitygroup.Kernel, nodeID, uplink string, protected []netip.Prefix) (*ProjectNetworkRuntime, error) {
	if b == nil || b.Conn == nil || journal == nil || kernel == nil || nodeID == "" || !journal.ProjectScoped() || journal.Path() != profile.JournalPath() {
		return nil, fmt.Errorf("local project network runtime and exact journal required")
	}
	uri, err := b.Conn.GetURI()
	if err != nil || uri != "qemu:///system" {
		return nil, fmt.Errorf("project network libvirt writer must be local")
	}
	hostID, err := b.HostUUID()
	if err != nil || hostID != profile.HostUUID {
		return nil, fmt.Errorf("project network host UUID differs")
	}
	namespace, err := sgNamespace()
	if err != nil {
		return nil, err
	}
	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil || strings.TrimSpace(string(machineID)) == "" {
		return nil, fmt.Errorf("local project network machine identity unavailable")
	}
	source := &nativeSGPortSource{backend: b, machineID: strings.TrimSpace(string(machineID)), hostUUID: hostID, namespace: namespace}
	return &ProjectNetworkRuntime{backend: b, journal: journal, kernel: kernel, profile: profile,
		reader:       sgPortReader{nodeID: nodeID, hostUUID: hostID, source: source},
		egressUplink: uplink, protected: append([]netip.Prefix(nil), protected...)}, nil
}

// Serialize concurrent callers before opening a journal operation. This is
// separate from the kernel lease, which still fences other processes.
func (n *ProjectNetworkRuntime) acquireWriter(ctx context.Context, timeout time.Duration) (func(), error) {
	n.writerOnce.Do(func() { n.writer = make(chan struct{}, 1) })
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case n.writer <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-n.writer
			return nil, err
		}
		return func() { <-n.writer }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, &policy.Error{Code: domain.CodeConflict, Message: "project network writer busy; no new operation started"}
	}
}

func (n *ProjectNetworkRuntime) LockProjectNetwork(ctx context.Context) (func(), error) {
	release, err := n.acquireWriter(ctx, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if err := n.reader.source.GuardHost(); err != nil {
		release()
		return nil, err
	}
	lease, err := n.kernel.LockProjectRoutes()
	if err != nil {
		release()
		return nil, err
	}
	n.lease = lease
	return func() {
		_ = lease.Close()
		n.lease = nil
		release()
	}, nil
}

func (n *ProjectNetworkRuntime) OccupiedIPv4(ctx context.Context) ([]netip.Prefix, error) {
	if n.lease == nil {
		return nil, fmt.Errorf("project network lease required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	occupied := append([]netip.Prefix(nil), n.protected...)
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				return nil, fmt.Errorf("interface route inventory unavailable")
			}
			if prefix.Addr().Is4() && prefix.Bits() != 0 {
				occupied = append(occupied, prefix.Masked())
			}
		}
	}
	routes, err := occupiedProjectRoutes()
	if err != nil {
		return nil, err
	}
	return append(occupied, routes...), nil
}

func (n *ProjectNetworkRuntime) ConfigureEgress(profile vpc.EgressProfile) error {
	if !profile.Valid() || len(n.protected) == 0 {
		return fmt.Errorf("invalid egress profile")
	}
	iface, err := net.InterfaceByName(n.egressUplink)
	if err != nil {
		return err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err == nil && prefix.Addr() == profile.Source && prefix.Contains(profile.Resolver) && profile.Resolver != prefix.Masked().Addr() {
			n.external = profile
			return nil
		}
	}
	return fmt.Errorf("source and DNS must be on the configured uplink")
}

func (n *ProjectNetworkRuntime) CheckProjectNetworkRequest(ctx context.Context, request store.ProjectNetworkRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	scoped := request.Egress != nil && !request.Egress.Delete && len(request.Egress.Resource.PeerVMIDs) == 0
	if scoped && !n.external.Valid() {
		return fmt.Errorf("scoped NAT requires a node egress profile")
	}
	if !scoped {
		return nil
	}
	refused := &policy.Error{Code: domain.CodePolicyDeny, Message: "NAT requires a pinned active uplink, protected routes and IPv4 forwarding"}
	if n.egressUplink == "" || len(n.protected) == 0 {
		return refused
	}
	iface, err := net.InterfaceByName(n.egressUplink)
	if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return refused
	}
	forwarding, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return refused
	}
	switch strings.TrimSpace(string(forwarding)) {
	case "1":
		return nil
	case "0":
		// An explicitly routed project need not change host-wide forwarding.
	default:
		return refused
	}
	if !interfaceIPv4Forwarding(iface.Name) {
		return refused
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return refused
	}
	hasSubnet := false
	for _, network := range networks {
		if network.VPCID == "" || network.VPCID != request.ID {
			continue
		}
		subnet, err := desiredProjectSubnet(n.profile.Authority(), network)
		if err != nil || !interfaceIPv4Forwarding(subnet.bridge) {
			return refused
		}
		hasSubnet = true
	}
	if !hasSubnet {
		return refused
	}
	return nil
}

func interfaceIPv4Forwarding(name string) bool {
	value, err := os.ReadFile(filepath.Join("/proc/sys/net/ipv4/conf", name, "forwarding"))
	return err == nil && strings.TrimSpace(string(value)) == "1"
}

func (n *ProjectNetworkRuntime) CheckProjectNetworkPlan(ctx context.Context, plan store.ProjectNetworkPlan) error {
	if err := n.journal.CheckProjectNetworkIdle(); err != nil {
		return err
	}
	current, err := n.ObserveProjectNetwork(ctx, plan)
	if err != nil || !store.SameProjectNetwork(current, plan.Before) {
		return &policy.Error{Code: domain.CodeUnknownState, Message: "project firewall or native preimage is unavailable"}
	}
	return nil
}

func occupiedProjectRoutes() ([]netip.Prefix, error) {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	var routes []netip.Prefix
	for _, message := range messages {
		if message.Header.Type != syscall.RTM_NEWROUTE {
			continue
		}
		if len(message.Data) < syscall.SizeofRtMsg || message.Data[0] != syscall.AF_INET || message.Data[1] > 32 {
			return nil, fmt.Errorf("invalid IPv4 route inventory")
		}
		bits := int(message.Data[1])
		if bits == 0 {
			continue // Default routes reserve no address block.
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&message)
		if err != nil {
			return nil, err
		}
		found := false
		for _, attr := range attrs {
			if attr.Attr.Type != syscall.RTA_DST {
				continue
			}
			if found || len(attr.Value) != 4 {
				return nil, fmt.Errorf("invalid IPv4 route destination")
			}
			found = true
			var addr [4]byte
			copy(addr[:], attr.Value)
			routes = append(routes, netip.PrefixFrom(netip.AddrFrom4(addr), bits).Masked())
		}
		if !found {
			return nil, fmt.Errorf("IPv4 route destination unavailable")
		}
	}
	return routes, nil
}

// The installed route table seals the exact v1 wire layout. Keep its
// reserved zero slot only in the digest, never in requests, API or policy.
func projectRouteIdentity(networks []store.ProjectNetwork) ([]byte, error) {
	type sealedNetwork struct {
		EgressResources []vpc.EgressResource      `json:"egress_resources,omitempty"`
		ID              string                    `json:"id"`
		Name            string                    `json:"name"`
		CIDR            string                    `json:"cidr"`
		VPCID           string                    `json:"vpc_id,omitempty"`
		Reserved        bool                      `json:"egress_nat"`
		Version         int                       `json:"version"`
		SecurityGroups  *vpc.GroupConfig          `json:"security_groups,omitempty"`
		ALBs            []store.ProjectALB        `json:"albs,omitempty"`
		PostgreSQL      []store.ProjectPostgreSQL `json:"postgresql,omitempty"`
	}
	rows := make([]sealedNetwork, len(networks))
	for i, n := range networks {
		rows[i] = sealedNetwork{n.EgressResources, n.ID, n.Name, n.CIDR, n.VPCID, false, n.Version, n.SecurityGroups, n.ALBs, n.PostgreSQL}
	}
	return json.Marshal(rows)
}

// Both the before and after views use the exact leased TAP set, including
// recovery of a detached port. Never grant the deploy UID an entire subnet.
func stageGuestSSHPort(ports []projectPort, image string) bool {
	// ApplyProjectSSH grants the deployment UID access to every leased port
	// in this view. Validate the entire set before enabling that UID.
	ids, ips, macs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, port := range ports {
		vm := port.vm
		if !admittedStagePort(port, image) || ids[vm.VmID] || ips[vm.IP] || macs[vm.Mac] {
			return false
		}
		ids[vm.VmID], ips[vm.IP], macs[vm.Mac] = true, true, true
	}
	return len(ports) > 0
}

func admittedStagePort(port projectPort, image string) bool {
	return false
}

func (n *ProjectNetworkRuntime) firewallView(networks []store.ProjectNetwork, ports []projectPort) (securitygroup.ProjectDataplane, error) {
	return n.firewallViewWithProfiles(networks, ports, n.albLAN, n.gatewayServices)
}

func (n *ProjectNetworkRuntime) firewallViewWithProfiles(networks []store.ProjectNetwork, ports []projectPort, lan *ProjectALBLAN, gatewayServices []vpc.GatewayService) (securitygroup.ProjectDataplane, error) {
	return n.firewallViewWithPeers(networks, ports, lan, gatewayServices, n.albPeer, n.albHTTPPeers, n.servicePeers)
}

func (n *ProjectNetworkRuntime) firewallViewWithPeers(networks []store.ProjectNetwork, ports []projectPort, lan *ProjectALBLAN, gatewayServices []vpc.GatewayService, alb *vpc.ALBPeer, http []vpc.ALBPeer, services []vpc.ServicePeer) (securitygroup.ProjectDataplane, error) {
	var result securitygroup.ProjectDataplane
	if len(networks) == 0 && len(ports) == 0 {
		return result, nil
	}
	authority := n.profile.Authority()
	sort.Slice(networks, func(i, j int) bool { return networks[i].ID < networks[j].ID })
	raw, err := projectRouteIdentity(networks)
	if err != nil {
		return result, err
	}
	seal := sha256.Sum256([]byte(authority + "\x00" + string(raw)))
	policy := vpc.RoutePolicy{External: n.external, Table: n.kernel.ProjectRouteTable(), Seal: fmt.Sprintf("%x", seal), Uplink: n.egressUplink, Protected: n.protected}
	parents := make(map[string]store.ProjectNetwork)
	for _, network := range networks {
		if network.VPCID == "" {
			parents[network.ID] = network
		}
	}
	for _, network := range networks {
		if network.VPCID == "" {
			continue
		}
		parent, ok := parents[network.VPCID]
		if !ok {
			return result, fmt.Errorf("subnet parent unavailable")
		}
		definition, err := desiredProjectSubnet(authority, network)
		if err != nil {
			return result, err
		}
		policy.Subnets = append(policy.Subnets, vpc.RoutedSubnet{
			Bridge: definition.bridge, VPCID: parent.ID, Prefix: definition.gateway.Masked(),
		})
	}
	policy.SecurityGroups, err = projectPolicySnapshots(n.profile.ID, networks, ports)
	if err != nil {
		return result, err
	}
	policy.Ingress, err = applyProjectALBPolicy(lan, networks, policy.SecurityGroups)
	if err != nil {
		return result, err
	}
	if alb != nil {
		policy.ALBPeer, err = projectALBPeerForward(*alb, authority, networks, policy.SecurityGroups)
		if err != nil {
			return result, err
		}
	}
	for _, peer := range http {
		forward, err := projectALBPeerForward(peer, authority, networks, policy.SecurityGroups)
		if err != nil {
			return result, err
		}
		if forward != nil {
			policy.ALBHTTPPeers = append(policy.ALBHTTPPeers, *forward)
		}
	}
	var servicePeers, sqlPeers []vpc.ServicePeer
	for _, peer := range services {
		if peer.PostgreSQLWriteIP.IsValid() {
			sqlPeers = append(sqlPeers, peer)
		} else {
			servicePeers = append(servicePeers, peer)
		}
	}
	policy.ServicePeers, err = vpc.ApplyServicePeers(authority, servicePeers, policy.SecurityGroups, policy.ALBPeer)
	if err != nil {
		return result, err
	}
	policy.GatewayServices, err = vpc.ApplyGatewayServices(authority, gatewayServices, policy.Subnets, policy.SecurityGroups)
	if err != nil {
		return result, err
	}
	policy.PostgreSQL, err = applyProjectPostgreSQLPolicy(n.postgresql, n.postgresqlBackup, networks, policy.SecurityGroups)
	if err != nil {
		return result, err
	}
	sqlForwards, err := applyProjectPostgreSQLPeers(authority, sqlPeers, networks, policy.SecurityGroups)
	if err != nil {
		return result, err
	}
	policy.ServicePeers = append(policy.ServicePeers, sqlForwards...)
	uid := n.AdminSSHUID
	if n.StageGuestSSHImage != "" && stageGuestSSHPort(ports, n.StageGuestSSHImage) {
		uid = 996
	}
	policy.GatewayServices, err = vpc.ApplyProjectSSH(uid, policy.GatewayServices, policy.Subnets, policy.SecurityGroups)
	if err != nil {
		return result, err
	}
	for _, parent := range networks {
		if len(parent.EgressResources) == 0 {
			continue
		}
		var selected []netip.Prefix
		for _, resource := range parent.EgressResources {
			for _, id := range resource.SubnetIDs {
				found := false
				for _, child := range networks {
					if child.ID == id && child.VPCID == parent.ID {
						prefix, e := netip.ParsePrefix(child.CIDR)
						if e != nil {
							return result, e
						}
						selected = append(selected, prefix)
						found = true
						break
					}
				}
				if !found {
					return result, fmt.Errorf("NAT subnet unavailable")
				}
			}
		}
		if err := policy.BindEgress(parent.ID, selected, parent.EgressResources); err != nil {
			return result, err
		}
	}
	result.Routes, err = vpc.RenderRouteTable(policy)
	if err != nil {
		return result, err
	}
	policy.InstallEgressGroups()
	if len(ports) != 0 {
		compiled, err := vpc.CompileNodePolicy(securitygroup.Policy{}, policy.SecurityGroups)
		if err != nil {
			return result, err
		}
		result.Ports = &compiled
	}
	return result, nil
}

func (n *ProjectNetworkRuntime) firewallViews(ctx context.Context, plan store.ProjectNetworkPlan) (securitygroup.ProjectDataplane, securitygroup.ProjectDataplane, error) {
	var empty securitygroup.ProjectDataplane
	before, err := n.journal.ProjectNetworks()
	if err != nil {
		return empty, empty, err
	}
	after := make([]store.ProjectNetwork, 0, len(before)+1)
	matched := false
	for _, network := range before {
		if plan.Before != nil && network.ID == plan.Before.ID {
			matched = true
			if !store.SameProjectNetwork(&network, plan.Before) {
				return empty, empty, fmt.Errorf("project network journal preimage differs")
			}
			continue
		}
		after = append(after, network)
	}
	if plan.Before != nil && !matched {
		return empty, empty, fmt.Errorf("project network journal preimage missing")
	}
	if plan.After != nil {
		after = append(after, *plan.After)
	}
	ports, err := n.projectPorts(ctx, before, "", false)
	if err != nil {
		return empty, empty, err
	}
	beforeView, err := n.firewallView(before, ports)
	if err != nil {
		return empty, empty, err
	}
	afterView, err := n.firewallView(after, ports)
	return beforeView, afterView, err
}

func (n *ProjectNetworkRuntime) ObserveProjectNetwork(ctx context.Context, plan store.ProjectNetworkPlan) (*store.ProjectNetwork, error) {
	if n.lease == nil {
		return nil, fmt.Errorf("project network lease required")
	}
	before, after, err := n.firewallViews(ctx, plan)
	if err != nil {
		return nil, err
	}
	observed, err := n.lease.Observe(ctx)
	if err != nil {
		return nil, err
	}
	if parked, resource, err := n.observeParkedProjectDelete(plan, observed); parked || err != nil {
		return resource, err
	}
	desired, err := observed.Matches(after)
	if err != nil {
		return nil, err
	}
	var resource *store.ProjectNetwork
	if desired {
		resource = plan.After
	} else {
		original, err := observed.Matches(before)
		if err != nil || !original {
			return nil, fmt.Errorf("project firewall matches neither authorized image: %v", err)
		}
		resource = plan.Before
	}
	oldALB, nextALB, err := changedProjectALB(plan)
	if err != nil {
		return nil, err
	}
	if oldALB != nil || nextALB != nil {
		guest, err := n.projectALBGuest(ctx, "observe", oldALB, nextALB)
		if err != nil || desired && guest != "after" && guest != "both" {
			return nil, fmt.Errorf("ALB guest and network images do not converge: %v", err)
		}
		// The exact staged/new guest image with the old firewall can be
		// reconciled by the original intent. The new admission is still closed.
	}
	oldPostgreSQL, nextPostgreSQL, err := changedProjectPostgreSQL(plan)
	if err != nil {
		return nil, err
	}
	if isAdditionalDatabaseChange(oldPostgreSQL, nextPostgreSQL) {
		ready, err := n.changeAdditionalDatabase(ctx, oldPostgreSQL, nextPostgreSQL, plan.OperationID, false)
		if err != nil {
			return nil, err
		}
		if desired && !ready {
			// An empty application group can yield identical firewall images.
			// The guest proof then decides whether the original intent can resume.
			original, err := observed.Matches(before)
			if err != nil || !original {
				return nil, fmt.Errorf("additional PostgreSQL policy and database state do not converge")
			}
			resource = plan.Before
		}
	} else if oldPostgreSQL != nil || nextPostgreSQL != nil {
		if err := n.projectPostgreSQLTransition(ctx, plan, oldPostgreSQL, nextPostgreSQL, false, desired); err != nil {
			return nil, err
		}
	}
	target := plan.After
	if target == nil {
		target = plan.Before
	}
	if target != nil && target.VPCID != "" {
		definition, err := desiredProjectSubnet(n.profile.Authority(), *target)
		if err != nil {
			return nil, err
		}
		network, active, err := n.backend.ownedProjectSubnet(definition)
		if err != nil {
			return nil, err
		}
		if network != nil {
			defer network.Free()
		}
		if plan.After == nil {
			if err := n.backend.checkProjectSubnetUnused(definition, network, active); err != nil {
				return nil, err
			}
		}
		if resource == nil && network != nil {
			return nil, fmt.Errorf("removed subnet still has a native definition")
		}
		if resource != nil && !active && (plan.After != nil || network == nil) {
			dispatched, err := n.projectDeleteDispatched(plan)
			if err != nil || !dispatched {
				return nil, fmt.Errorf("native subnet and route policy have not reached the same image: %v", err)
			}
		}
	}
	return resource, nil
}

func (n *ProjectNetworkRuntime) projectDeleteDispatched(plan store.ProjectNetworkPlan) (bool, error) {
	if plan.Before == nil || plan.After != nil || plan.OperationID == "" {
		return false, nil
	}
	op, err := n.journal.GetOperation(plan.OperationID)
	return err == nil && op.Status == domain.OpRunning, err
}

// A fully parked project can remove its unused definitions without opening a
// bridge or creating firewall tables. Only a scoped, empty dataplane qualifies.
func (n *ProjectNetworkRuntime) observeParkedProjectDelete(plan store.ProjectNetworkPlan, observed securitygroup.ProjectDataplaneObservation) (bool, *store.ProjectNetwork, error) {
	if plan.Before == nil || plan.After != nil ||
		n.kernel.ProjectRouteTable() != "clavirt_vpc_"+n.profile.Authority() {
		return false, nil, nil
	}
	empty, err := observed.Matches(securitygroup.ProjectDataplane{})
	if err != nil || !empty {
		return false, nil, err
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return false, nil, err
	}
	dispatched, err := n.projectDeleteDispatched(plan)
	if err != nil {
		return false, nil, err
	}
	removed := plan.Before.VPCID == "" && dispatched
	for _, resource := range networks {
		if len(resource.EgressResources) > 0 || len(resource.ALBs) != 0 || len(resource.PostgreSQL) != 0 {
			return false, nil, fmt.Errorf("parked project still declares forwarding or publications")
		}
		if resource.VPCID == "" {
			continue
		}
		definition, err := desiredProjectSubnet(n.profile.Authority(), resource)
		if err != nil {
			return false, nil, err
		}
		network, active, err := n.backend.ownedProjectSubnet(definition)
		if err != nil {
			return false, nil, err
		}
		if network != nil {
			network.Free()
		} else if resource.ID != plan.Before.ID || !dispatched {
			return false, nil, fmt.Errorf("parked subnet definition is missing before delete")
		} else {
			removed = true
		}
		if active {
			return false, nil, fmt.Errorf("parked subnet is active without its firewall")
		}
		if err := n.backend.checkProjectSubnetUnused(definition, nil, false); err != nil {
			return false, nil, err
		}
	}
	if removed {
		return true, nil, nil
	}
	return true, plan.Before, nil
}

func (n *ProjectNetworkRuntime) ApplyProjectNetwork(ctx context.Context, plan store.ProjectNetworkPlan) error {
	if n.lease == nil {
		return fmt.Errorf("project network lease required")
	}
	before, after, err := n.firewallViews(ctx, plan)
	if err != nil {
		return err
	}
	if plan.Before != nil && plan.After == nil {
		observed, err := n.lease.Observe(ctx)
		if err != nil {
			return err
		}
		parked, _, err := n.observeParkedProjectDelete(plan, observed)
		if err != nil {
			return err
		}
		if parked {
			if plan.Before.VPCID == "" {
				return nil
			}
			definition, err := desiredProjectSubnet(n.profile.Authority(), *plan.Before)
			if err != nil {
				return err
			}
			return n.backend.removeProjectSubnet(definition, func() error {
				return n.verifyFirewall(ctx, securitygroup.ProjectDataplane{})
			})
		}
	}
	if plan.Before != nil && plan.Before.VPCID != "" && plan.After == nil {
		definition, err := desiredProjectSubnet(n.profile.Authority(), *plan.Before)
		if err != nil {
			return err
		}
		if err := n.backend.removeProjectSubnet(definition, func() error { return n.verifyFirewall(ctx, before) }); err != nil {
			return err
		}
	}
	oldALB, nextALB, err := changedProjectALB(plan)
	if err != nil {
		return err
	}
	if oldALB != nil || nextALB != nil {
		guest, err := n.projectALBGuest(ctx, "apply", oldALB, nextALB)
		if err != nil || guest != "after" && guest != "both" {
			return fmt.Errorf("ALB guest effect not confirmed: %v", err)
		}
	}
	oldPostgreSQL, nextPostgreSQL, err := changedProjectPostgreSQL(plan)
	if err != nil {
		return err
	}
	if isAdditionalDatabaseChange(oldPostgreSQL, nextPostgreSQL) {
		if _, err := n.changeAdditionalDatabase(ctx, oldPostgreSQL, nextPostgreSQL, plan.OperationID, true); err != nil {
			return err
		}
		// Consult the original guest state before opening the new group.
		for attempt := 0; ; attempt++ {
			ready, err := n.changeAdditionalDatabase(ctx, oldPostgreSQL, nextPostgreSQL, plan.OperationID, false)
			if ready && err == nil {
				break
			}
			if err != nil || attempt == 5 {
				return fmt.Errorf("managed PostgreSQL child is not confirmed on both members")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	} else if oldPostgreSQL != nil || nextPostgreSQL != nil {
		if err := n.projectPostgreSQLTransition(ctx, plan, oldPostgreSQL, nextPostgreSQL, true, false); err != nil {
			return err
		}
	}
	if err := n.lease.Replace(ctx, before, after); err != nil {
		return err
	}
	if plan.Before == nil && plan.After != nil && plan.After.VPCID != "" {
		definition, err := desiredProjectSubnet(n.profile.Authority(), *plan.After)
		if err != nil {
			return err
		}
		return n.backend.ensureProjectSubnet(definition, func() error { return n.verifyFirewall(ctx, after) })
	}
	return nil
}

func (n *ProjectNetworkRuntime) ValidateProjectSubnet(ctx context.Context, lease store.ProjectSubnetLease) error {
	if n.lease == nil {
		return fmt.Errorf("project network lease required")
	}
	state, err := n.journal.ProjectNetworks()
	if err != nil {
		return err
	}
	ports, err := n.projectPorts(ctx, state, "", false)
	if err != nil {
		return err
	}
	expected, err := n.firewallView(state, ports)
	if err != nil {
		return err
	}
	if err := n.verifyFirewall(ctx, expected); err != nil {
		return err
	}
	return n.validateProjectSubnet(state, lease)
}

func (n *ProjectNetworkRuntime) verifyFirewall(ctx context.Context, expected securitygroup.ProjectDataplane) error {
	observed, err := n.lease.Observe(ctx)
	if err != nil {
		return err
	}
	if matches, err := observed.Matches(expected); err != nil || !matches {
		return fmt.Errorf("project firewall is not verified: %v", err)
	}
	return nil
}

func (n *ProjectNetworkRuntime) validateProjectSubnet(state []store.ProjectNetwork, lease store.ProjectSubnetLease) error {
	return n.checkProjectSubnetLease(state, lease, false)
}

func (n *ProjectNetworkRuntime) checkProjectSubnetLease(state []store.ProjectNetwork, lease store.ProjectSubnetLease, allowInactive bool) error {
	for _, network := range state {
		if network.ID != lease.SubnetID || network.VPCID == "" {
			continue
		}
		definition, err := desiredProjectSubnet(n.profile.Authority(), network)
		if err != nil {
			return err
		}
		prefix := definition.gateway.Masked()
		ip, err := netip.ParseAddr(lease.IPv4)
		if err != nil || lease.NetworkName != definition.name || lease.Gateway != definition.gateway.Addr().String() ||
			lease.PrefixBits != prefix.Bits() || !prefix.Contains(ip) || !prefix.Contains(ip.Next()) || ip.Compare(definition.gateway.Addr()) <= 0 {
			return fmt.Errorf("subnet lease differs from its authorized native gateway")
		}
		native, active, err := n.backend.ownedProjectSubnet(definition)
		if native != nil {
			defer native.Free()
		}
		if err != nil || native == nil {
			return fmt.Errorf("native project subnet unavailable")
		}
		if !active {
			if allowInactive {
				return requireProjectBridgeAbsent(definition.bridge)
			}
			return fmt.Errorf("native project subnet unavailable")
		}
		iface, err := net.InterfaceByName(definition.bridge)
		if err != nil {
			return err
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return err
		}
		for _, addr := range addrs {
			if addr.String() == definition.gateway.String() {
				return nil
			}
		}
		return fmt.Errorf("native subnet gateway readback differs")
	}
	return fmt.Errorf("authorized subnet lease no longer exists")
}

func (n *ProjectNetworkRuntime) ConfirmClosedProjectPort(ctx context.Context, lease store.ProjectSubnetLease, uuid string) error {
	if err := n.ValidateProjectSubnet(ctx, lease); err != nil {
		return err
	}
	return n.confirmClosedProjectPort(lease, uuid)
}

func (n *ProjectNetworkRuntime) ConfirmAbsentProjectPort(ctx context.Context, lease store.ProjectSubnetLease, uuid string) error {
	if err := n.ValidateProjectSubnet(ctx, lease); err != nil {
		return err
	}
	if _, found, err := n.backend.LookupUUID(lease.VMName); err != nil || found {
		return fmt.Errorf("original subnet VM name absence unconfirmed")
	}
	guest, err := n.backend.Conn.LookupDomainByUUIDString(uuid)
	if err == nil {
		defer guest.Free()
	}
	if !isNoDomain(err) {
		return fmt.Errorf("original subnet VM UUID absence unconfirmed")
	}
	return nil
}

func (n *ProjectNetworkRuntime) confirmClosedProjectPort(lease store.ProjectSubnetLease, uuid string) error {
	guest, err := n.backend.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return err
	}
	defer guest.Free()
	name, err := guest.GetName()
	if err != nil || name != lease.VMName {
		return fmt.Errorf("project subnet VM identity differs")
	}
	state, _, err := guest.GetState()
	if err != nil || state != libvirt.DOMAIN_SHUTOFF {
		return fmt.Errorf("project subnet VM must be inactive")
	}
	persistent, err := guest.IsPersistent()
	if err != nil || !persistent {
		return fmt.Errorf("project subnet VM requires a persistent definition")
	}
	autostart, err := guest.GetAutostart()
	if err != nil || autostart {
		return fmt.Errorf("project subnet VM must keep autostart disabled")
	}
	saved, err := guest.HasManagedSaveImage(0)
	if err != nil || saved {
		return fmt.Errorf("project subnet VM must boot from the closed persistent definition")
	}
	raw, err := guest.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	if err != nil {
		return err
	}
	raw, err = n.primaryProjectXML(lease.VMName, raw, false)
	if err != nil {
		return err
	}
	vm := domain.VmRecord{Name: lease.VMName, LibvirtUUID: uuid, Mac: lease.MAC}
	_, network, down, err := sgPortXML(raw, vm, false)
	if err != nil || network != "network:"+lease.NetworkName || !down {
		return fmt.Errorf("project subnet VM port readback differs from the closed reservation")
	}
	return nil
}
