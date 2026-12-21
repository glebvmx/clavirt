package store

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"

	"github.com/glebvmx/clavirt/internal/alb"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/vpc"
)

type ProjectALBTarget struct {
	VMID string `json:"vm_id"`
	Port uint16 `json:"port"`
}

type ProjectALBRoute struct {
	Hostname   string             `json:"hostname"`
	PathPrefix string             `json:"path_prefix"`
	HealthPath string             `json:"health_path"`
	Targets    []ProjectALBTarget `json:"targets"`
}

type ProjectALBSpec struct {
	VPCID          string            `json:"vpc_id"`
	AppsSubnetID   string            `json:"apps_subnet_id"`
	ProxyVMID      string            `json:"proxy_vm_id"`
	CertificateRef string            `json:"certificate_ref"`
	HTTPRoutes     []ProjectALBRoute `json:"http_routes"`
	GitSSH         ProjectALBTarget  `json:"git_ssh"`
}

type ProjectALB struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Version  int               `json:"version"`
	Frontend netip.Addr        `json:"frontend_ip"`
	Spec     ProjectALBSpec    `json:"spec"`
	Resolved alb.TraefikConfig `json:"resolved"`
}

type ProjectALBChange struct {
	ID              string         `json:"id,omitempty"`
	Name            string         `json:"name,omitempty"`
	Frontend        netip.Addr     `json:"frontend_ip,omitempty"`
	Spec            ProjectALBSpec `json:"spec,omitempty"`
	ExpectedVersion int            `json:"expected_version"`
	Delete          bool           `json:"delete,omitempty"`
}

// ConfigureALBPeer is called at startup from the protected node profile.
func (s *Store) ConfigureALBPeer(peer vpc.ALBPeer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ProjectScoped() || len(s.albPeers) >= 8 {
		return fmt.Errorf("ALB peer requires a single project authority")
	}
	if err := peer.Validate(s.project.Authority()); err != nil {
		return err
	}
	if peer.Proxy.Authority == s.project.Authority() {
		for _, existing := range s.albPeers {
			if existing.Backend.VM == peer.Backend.VM {
				return fmt.Errorf("duplicate ALB backend peer")
			}
		}
		s.albPeers = append(s.albPeers, peer)
	}
	return nil
}

// ProjectALBConfig reads the committed network state and exact VM leases in
// one SQLite snapshot. Only the proxy VM supplies the guest listen address,
// while remote targets must match the explicit node-owned peer binding.
func (s *Store) ProjectALBConfig(spec ProjectALBSpec) (alb.FileSet, error) {
	if !s.ProjectScoped() {
		return alb.FileSet{}, sgError(domain.CodePolicyDeny, "project ALB requires a project journal")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return alb.FileSet{}, err
	}
	defer s.db.Exec(`ROLLBACK`)
	networks, err := s.projectNetworksLocked()
	if err != nil {
		return alb.FileSet{}, err
	}
	config, err := s.resolveProjectALBLocked(spec, networks)
	if err != nil {
		return alb.FileSet{}, err
	}
	return config.Render()
}

func (s *Store) resolveProjectALBLocked(spec ProjectALBSpec, networks map[string]ProjectNetwork) (alb.TraefikConfig, error) {
	if len(spec.HTTPRoutes) == 0 || len(spec.HTTPRoutes) > 64 {
		return alb.TraefikConfig{}, sgError(domain.CodeUsage, "one to 64 HTTP routes required")
	}
	vpc, vpcExists := networks[spec.VPCID]
	apps, appsExists := networks[spec.AppsSubnetID]
	if !vpcExists || vpc.VPCID != "" || !appsExists || apps.VPCID != vpc.ID {
		return alb.TraefikConfig{}, sgError(domain.CodeOwnership, "ALB apps subnet must belong to the selected VPC")
	}
	resolve := func(vmID string, appsOnly bool) (netip.Addr, error) {
		vm, err := s.getVMLocked(vmID)
		if err != nil {
			return netip.Addr{}, err
		}
		subnet, found := networks[vm.SubnetID]
		if !found || subnet.VPCID != vpc.ID || appsOnly && (subnet.ID != apps.ID || vm.VmID == spec.ProxyVMID) ||
			(vm.State != domain.VmStopped && vm.State != domain.VmActive) {
			return netip.Addr{}, sgError(domain.CodeOwnership, "ALB VM is outside its designated subnet or unavailable")
		}
		lease, err := s.projectVMSubnetLeaseLocked(vm)
		if err != nil {
			return netip.Addr{}, err
		}
		return netip.ParseAddr(lease.IPv4)
	}
	proxy, err := resolve(spec.ProxyVMID, false)
	if err != nil {
		return alb.TraefikConfig{}, err
	}
	targetIPs := make(map[string]netip.Addr)
	endpoint := func(target ProjectALBTarget, hostname string) (alb.Endpoint, error) {
		for _, peer := range s.albPeers {
			if target.VMID != peer.Backend.VM {
				continue
			}
			_, approvedHTTPS := peer.HTTPSCertificate(hostname)
			proxyVM, err := s.getVMLocked(spec.ProxyVMID)
			if err != nil {
				return alb.Endpoint{}, err
			}
			if spec.VPCID != peer.Proxy.VPC || proxyVM.SubnetID != peer.Proxy.Subnet || proxyVM.Mac != peer.Proxy.MAC ||
				spec.ProxyVMID != peer.Proxy.VM || proxy != peer.Proxy.IP ||
				!(hostname == "" && peer.SSH != 0 && target.Port == peer.SSH || approvedHTTPS && target.Port == peer.HTTP) {
				return alb.Endpoint{}, sgError(domain.CodeOwnership, "ALB target is outside the pinned peer binding")
			}
			return alb.Endpoint{IP: peer.Backend.IP, Port: target.Port}, nil
		}
		ip, known := targetIPs[target.VMID]
		if !known {
			var err error
			ip, err = resolve(target.VMID, true)
			if err != nil {
				return alb.Endpoint{}, err
			}
			targetIPs[target.VMID] = ip
		}
		return alb.Endpoint{IP: ip, Port: target.Port}, nil
	}
	config := alb.TraefikConfig{ListenIP: proxy, CertificateRef: spec.CertificateRef}
	config.GitSSH, err = endpoint(spec.GitSSH, "")
	if err != nil {
		return alb.TraefikConfig{}, err
	}
	for _, rule := range spec.HTTPRoutes {
		if len(rule.Targets) == 0 || len(rule.Targets) > 32 {
			return alb.TraefikConfig{}, sgError(domain.CodeUsage, "one to 32 HTTP targets required")
		}
		route := alb.HTTPRoute{Hostname: rule.Hostname, PathPrefix: rule.PathPrefix, HealthPath: rule.HealthPath}
		for _, selected := range rule.Targets {
			target, err := endpoint(selected, rule.Hostname)
			if err != nil {
				return alb.TraefikConfig{}, err
			}
			for _, peer := range s.albPeers {
				if selected.VMID != peer.Backend.VM {
					continue
				}
				if config.HostCertificates == nil {
					config.HostCertificates = make(map[string]string)
				}
				certificate, _ := peer.HTTPSCertificate(rule.Hostname)
				config.HostCertificates[rule.Hostname] = certificate
			}
			route.Targets = append(route.Targets, target)
		}
		config.HTTPRoutes = append(config.HTTPRoutes, route)
	}
	if _, err := config.Render(); err != nil {
		return alb.TraefikConfig{}, sgError(domain.CodeUsage, err.Error())
	}
	return config, nil
}

func (s *Store) applyProjectALBChangeLocked(current ProjectNetwork, change ProjectALBChange, token string, networks map[string]ProjectNetwork) (ProjectNetwork, error) {
	if current.VPCID != "" {
		return current, sgError(domain.CodeUsage, "ALBs belong to a VPC")
	}
	index := -1
	for i, record := range current.ALBs {
		if record.ID == change.ID {
			index = i
			break
		}
	}
	switch {
	case change.ID == "" && (change.Delete || change.ExpectedVersion != 0):
		return current, sgError(domain.CodeUsage, "ALB create requires version zero")
	case change.ID != "" && index < 0:
		return current, sgError(domain.CodeNotFound, "project ALB not found")
	case index >= 0 && current.ALBs[index].Version != change.ExpectedVersion:
		return current, sgError(domain.CodeOCC, "project ALB version differs")
	}
	result := current
	result.Version++
	result.ALBs = append([]ProjectALB(nil), current.ALBs...)
	if change.Delete {
		result.ALBs = append(result.ALBs[:index], result.ALBs[index+1:]...)
		if len(result.ALBs) == 0 {
			result.ALBs = nil
		}
		return result, nil
	}
	if !projectID.MatchString(change.Name) || len(change.Name) > 63 || change.Spec.VPCID != current.ID ||
		!change.Frontend.Is4() || !change.Frontend.IsPrivate() {
		return current, sgError(domain.CodeUsage, "invalid ALB name, frontend or VPC")
	}
	if index < 0 && len(current.ALBs) >= 16 {
		return current, sgError(domain.CodeConflict, "VPC ALB count exhausts its bound")
	}
	if index >= 0 {
		original := current.ALBs[index]
		if original.Frontend != change.Frontend || original.Spec.ProxyVMID != change.Spec.ProxyVMID ||
			original.Spec.AppsSubnetID != change.Spec.AppsSubnetID {
			return current, sgError(domain.CodeUsage, "ALB frontend, proxy and apps subnet are immutable")
		}
	}
	for _, network := range networks {
		for _, cluster := range network.PostgreSQL {
			if cluster.Spec.WriteIP == change.Frontend || cluster.usesVM(change.Spec.ProxyVMID) ||
				projectALBSelectsVM(change.Spec, cluster.Spec.PrimaryVMID) || projectALBSelectsVM(change.Spec, cluster.Spec.StandbyVMID) {
				return current, sgError(domain.CodeConflict, "ALB resources overlap PostgreSQL")
			}
		}
		for _, record := range network.ALBs {
			if record.ID == change.ID {
				continue
			}
			if network.ID == current.ID && change.Name == record.Name || record.Frontend == change.Frontend ||
				record.Spec.ProxyVMID == change.Spec.ProxyVMID {
				return current, sgError(domain.CodeConflict, "ALB name, frontend or proxy is already in use")
			}
			if projectALBSelectsVM(record.Spec, change.Spec.ProxyVMID) || projectALBSelectsVM(change.Spec, record.Spec.ProxyVMID) {
				return current, sgError(domain.CodeConflict, "dedicated ALB proxies cannot be application targets")
			}
		}
	}
	for _, peer := range s.albPeers {
		if projectALBSelectsVM(change.Spec, peer.Backend.VM) && peer.ALB != change.ID {
			return current, sgError(domain.CodeOwnership, "peer export belongs to a different ALB")
		}
	}
	config, err := s.resolveProjectALBLocked(change.Spec, networks)
	if err != nil {
		return current, err
	}
	id := change.ID
	if id == "" {
		sum := sha256.Sum256([]byte("clavirt-alb\x00" + token))
		id = fmt.Sprintf("alb-%x", sum[:16])
	}
	record := ProjectALB{
		ID: id, Name: change.Name, Version: change.ExpectedVersion + 1,
		Frontend: change.Frontend, Spec: change.Spec, Resolved: config,
	}
	if index < 0 {
		result.ALBs = append(result.ALBs, record)
	} else {
		result.ALBs[index] = record
	}
	if albProxyAssignedGroups(result) {
		return current, sgError(domain.CodeConflict, "ALB proxy already belongs to a general-purpose security group")
	}
	return result, nil
}

func projectALBSelectsVM(spec ProjectALBSpec, id string) bool {
	if spec.GitSSH.VMID == id {
		return true
	}
	for _, route := range spec.HTTPRoutes {
		for _, target := range route.Targets {
			if target.VMID == id {
				return true
			}
		}
	}
	return false
}

// Existing general-purpose groups cannot widen the dedicated proxy's target
// access. The ALB dataplane owns its group membership.
func albProxyAssignedGroups(vpc ProjectNetwork) bool {
	for _, balancer := range vpc.ALBs {
		for _, g := range vpc.EgressResources {
			for _, id := range slices.Concat(g.VMIDs, g.PeerVMIDs) {
				if id == balancer.Spec.ProxyVMID {
					return true
				}
			}
		}
	}
	if vpc.SecurityGroups == nil {
		return false
	}
	for _, balancer := range vpc.ALBs {
		for _, member := range vpc.SecurityGroups.Members {
			if member.VMID == balancer.Spec.ProxyVMID && len(member.Groups) != 0 {
				return true
			}
		}
	}
	return false
}
