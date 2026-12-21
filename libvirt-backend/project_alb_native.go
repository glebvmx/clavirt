//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"slices"
	"sort"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

//go:embed project_alb_guest.py
var projectALBGuestScript string
var projectALBClientVMID = regexp.MustCompile(`^vm-[1-9][0-9]{9,23}$`)

type projectALBGuestImage struct {
	Static           string            `json:"static"`
	Dynamic          string            `json:"dynamic"`
	IP               string            `json:"ip"`
	Hostnames        []string          `json:"hostnames"`
	CertificateRef   string            `json:"certificate_ref"`
	HostCertificates map[string]string `json:"host_certificates,omitempty"`
}

func (n *ProjectNetworkRuntime) ProjectALBConfigured() bool { return n.albLAN != nil }

// ConfigureProjectALB binds the existing project network writer to owner-pinned
// LAN addresses and the guest binary. It never creates or takes over an address.
func (n *ProjectNetworkRuntime) ConfigureProjectALB(lan ProjectALBLAN) error {
	if n.albLAN != nil || !copyHash.MatchString(lan.BinarySHA256) ||
		!lan.Clients.Addr().Is4() || !lan.Clients.Addr().IsPrivate() || lan.Clients != lan.Clients.Masked() ||
		lan.Clients.Bits() < 16 || lan.Clients.Bits() > 30 || len(lan.Frontends) == 0 || len(lan.Frontends) > 16 {
		return fmt.Errorf("ALB needs explicit LAN and binary authority")
	}
	for i, ip := range lan.Frontends {
		if !ip.Is4() || !lan.Clients.Contains(ip) || !lan.Clients.Contains(ip.Next()) || ip == lan.Clients.Addr() ||
			ip.String() == n.profile.Gateway || n.profile.LANAddresses[ip.String()] != "" {
			return fmt.Errorf("ALB frontend is outside its reserved LAN scope")
		}
		for _, prior := range lan.Frontends[:i] {
			if prior == ip {
				return fmt.Errorf("duplicate ALB frontend reservation")
			}
		}
	}
	lan.Frontends = append(lan.Frontends[:0:0], lan.Frontends...)
	if err := lan.validateHostHTTPS(lan.HostHTTPSFrontends); err != nil {
		return err
	}
	lan.HostHTTPSFrontends = slices.Clone(lan.HostHTTPSFrontends)
	if lan.PreviousHostHTTPS != nil {
		previous := slices.Clone(*lan.PreviousHostHTTPS)
		if err := lan.validateHostHTTPS(previous); err != nil {
			return err
		}
		lan.PreviousHostHTTPS = &previous
	}
	clients := lan.httpsClients()
	seen := make(map[ProjectALBHTTPSClient]bool, len(clients))
	for _, client := range clients {
		if !lan.contains(client.Frontend) || !projectALBClientVMID.MatchString(client.VMID) {
			return fmt.Errorf("internal HTTPS client requires a reserved ALB frontend and exact VM ID")
		}
		if seen[client] {
			return fmt.Errorf("duplicate project ALB internal HTTPS client")
		}
		seen[client] = true
	}
	validateFrontendClients := func(frontendClients []ProjectALBHTTPSClient) error {
		if len(frontendClients) > 16 {
			return fmt.Errorf("too many internal ALB frontend clients")
		}
		unique := make(map[ProjectALBHTTPSClient]bool, len(frontendClients))
		for _, client := range frontendClients {
			if !seen[client] || unique[client] {
				return fmt.Errorf("frontend HTTPS requires a distinct approved internal client")
			}
			unique[client] = true
		}
		return nil
	}
	if err := validateFrontendClients(lan.InternalFrontendHTTPSClients); err != nil {
		return err
	}
	lan.InternalFrontendHTTPSClients = slices.Clone(lan.InternalFrontendHTTPSClients)
	if lan.PreviousInternalFrontendHTTPSClients != nil {
		previous := slices.Clone(*lan.PreviousInternalFrontendHTTPSClients)
		if err := validateFrontendClients(previous); err != nil {
			return err
		}
		lan.PreviousInternalFrontendHTTPSClients = &previous
	}
	lan.InternalHTTPSClient = nil
	lan.InternalHTTPSClients = clients
	n.albLAN = &lan
	return nil
}

func (n *ProjectNetworkRuntime) checkProjectALBFrontend(record *store.ProjectALB) error {
	if record == nil || !n.albLAN.contains(record.Frontend) {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "ALB frontend lacks node authority"}
	}
	iface, err := net.InterfaceByName(n.albLAN.Interface)
	if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 ||
		!interfaceIPv4Forwarding(iface.Name) {
		return fmt.Errorf("ALB LAN interface is unavailable or IPv4 forwarding is off")
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return err
	}
	for _, raw := range addrs {
		if ip, ok := raw.(*net.IPNet); ok && ip.IP.String() == record.Frontend.String() {
			return nil
		}
	}
	return fmt.Errorf("ALB frontend address is not assigned to the pinned LAN interface")
}

func changedProjectALB(plan store.ProjectNetworkPlan) (before, after *store.ProjectALB, err error) {
	var old, next []store.ProjectALB
	if plan.Before != nil {
		old = plan.Before.ALBs
	}
	if plan.After != nil {
		next = plan.After.ALBs
	}
	oldByID := make(map[string]*store.ProjectALB, len(old))
	for i := range old {
		oldByID[old[i].ID] = &old[i]
	}
	for i := range next {
		record := &next[i]
		prior := oldByID[record.ID]
		delete(oldByID, record.ID)
		if !reflect.DeepEqual(prior, record) {
			if before != nil || after != nil {
				return nil, nil, fmt.Errorf("network intent changes more than one ALB")
			}
			before, after = prior, record
		}
	}
	for _, prior := range oldByID {
		if before != nil || after != nil {
			return nil, nil, fmt.Errorf("network intent changes more than one ALB")
		}
		before = prior
	}
	return before, after, nil
}

func projectALBImage(record *store.ProjectALB) (*projectALBGuestImage, error) {
	if record == nil {
		return nil, nil
	}
	view, err := record.Resolved.Render()
	if err != nil {
		return nil, err
	}
	static, err := json.Marshal(view.Static)
	if err != nil {
		return nil, err
	}
	dynamic, err := json.Marshal(view.Dynamic)
	if err != nil {
		return nil, err
	}
	found := make(map[string]bool)
	var hosts []string
	for _, route := range record.Resolved.HTTPRoutes {
		if !found[route.Hostname] {
			found[route.Hostname] = true
			hosts = append(hosts, route.Hostname)
		}
	}
	sort.Strings(hosts)
	return &projectALBGuestImage{
		Static: string(static), Dynamic: string(dynamic), IP: record.Resolved.ListenIP.String(),
		Hostnames: hosts, CertificateRef: record.Spec.CertificateRef, HostCertificates: record.Resolved.HostCertificates,
	}, nil
}

func (n *ProjectNetworkRuntime) projectALBGuest(ctx context.Context, mode string, before, after *store.ProjectALB) (string, error) {
	record := after
	if record == nil {
		record = before
	}
	if n.lease == nil || n.checkProjectALBFrontend(record) != nil {
		return "", fmt.Errorf("ALB guest path requires a node writer and observed frontend authority")
	}
	old, err := projectALBImage(before)
	if err != nil {
		return "", err
	}
	next, err := projectALBImage(after)
	if err != nil {
		return "", err
	}
	if reflect.DeepEqual(old, next) {
		return "both", nil
	}
	vm, err := n.journal.GetVM(record.Spec.ProxyVMID)
	if err != nil || vm.State != domain.VmActive || vm.IP != record.Resolved.ListenIP.String() ||
		before != nil && before.Spec.ProxyVMID != vm.VmID || vm.LibvirtUUID == "" {
		return "", fmt.Errorf("active ALB proxy differs from its original project VM")
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return "", err
	}
	subnet := projectSubnetByID(networks, vm.SubnetID)
	if subnet.VPCID != record.Spec.VPCID {
		return "", fmt.Errorf("ALB proxy is outside the recorded VPC")
	}
	definition, err := desiredProjectSubnet(n.profile.Authority(), subnet)
	if err != nil || !interfaceIPv4Forwarding(definition.bridge) {
		return "", fmt.Errorf("ALB proxy bridge forwarding is unavailable")
	}
	port, err := n.projectPort(ctx, vm, subnet)
	if err != nil || port.link.Binding.LinkDown {
		return "", fmt.Errorf("ALB proxy port identity unavailable")
	}
	payload, err := json.Marshal(map[string]any{
		"mode": mode, "before": old, "after": next, "binary_sha256": n.albLAN.BinarySHA256,
	})
	if err != nil || len(payload) > 2<<20 {
		return "", fmt.Errorf("ALB guest program input exceeds bound")
	}
	guard := func() error {
		if n.lease == nil {
			return fmt.Errorf("ALB node writer unavailable")
		}
		return n.reader.source.GuardHost()
	}
	rpc := func(command string, args any) (json.RawMessage, error) {
		dom, err := n.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
		if err != nil {
			return nil, err
		}
		defer dom.Free()
		request, err := json.Marshal(map[string]any{"execute": command, "arguments": args})
		if err != nil {
			return nil, err
		}
		reply, err := dom.QemuAgentCommand(string(request), libvirt.DomainQemuAgentCommandTimeout(5), 0)
		if err != nil || len(reply) > 32<<10 {
			return nil, fmt.Errorf("ALB guest RPC outcome unavailable")
		}
		var result struct {
			Return json.RawMessage `json:"return"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal([]byte(reply), &result) != nil || len(result.Return) == 0 || len(result.Error) != 0 {
			return nil, fmt.Errorf("ALB guest RPC returned no proof")
		}
		return result.Return, nil
	}
	raw, err := runFixedGuestAgent(ctx, payload, projectALBGuestScript, guard, rpc)
	if err != nil {
		return "", err
	}
	var proof struct {
		State string `json:"state"`
	}
	if json.Unmarshal(raw, &proof) != nil || (proof.State != "before" && proof.State != "after" && proof.State != "staged") {
		return "", fmt.Errorf("ALB guest did not prove its working image")
	}
	return proof.State, nil
}
