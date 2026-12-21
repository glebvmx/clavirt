//go:build linux && libvirt

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"

	"github.com/glebvmx/clavirt/internal/httpserver"
	"github.com/glebvmx/clavirt/internal/vpc"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

type projectVPCProfile struct {
	StageGuestSSHImage      string                         `json:"stage_guest_ssh_image,omitempty"`
	RetiringPeers           *libvirtbackend.RetiringPeers  `json:"retiring_peers,omitempty"`
	ScopedTables            bool                           `json:"scoped_tables,omitempty"`
	RestoreSubnets          bool                           `json:"restore_subnets_on_boot,omitempty"`
	HostShutdown            *projectHostShutdownProfile    `json:"host_shutdown,omitempty"`
	ColdSubnetStop          *libvirtbackend.ColdSubnetStop `json:"cold_subnet_stop,omitempty"`
	NodeID                  string                         `json:"node_id"`
	Authority               string                         `json:"project_authority_sha256"`
	Namespace               uint64                         `json:"network_namespace"`
	NFTPath                 string                         `json:"nft_path"`
	NFTSHA256               string                         `json:"nft_sha256"`
	External                *vpc.EgressProfile             `json:"egress_profile,omitempty"`
	Uplink                  string                         `json:"egress_uplink,omitempty"`
	Protected               []netip.Prefix                 `json:"protected_ipv4,omitempty"`
	ALBPeer                 *vpc.ALBPeer                   `json:"alb_peer,omitempty"`
	ALBHTTPPeers            []vpc.ALBPeer                  `json:"alb_http_peers,omitempty"`
	ServicePeers            []vpc.ServicePeer              `json:"service_peers,omitempty"`
	GatewayServices         []vpc.GatewayService           `json:"gateway_services,omitempty"`
	PreviousGatewayServices *[]vpc.GatewayService          `json:"previous_gateway_services,omitempty"`
	ALB                     *libvirtbackend.ProjectALBLAN  `json:"alb_lan,omitempty"`
	PostgreSQL              bool                           `json:"postgresql,omitempty"`
	PostgreSQLBackup        netip.Addr                     `json:"postgresql_backup_ipv4,omitempty"`
}

type projectHostShutdownProfile struct {
	Dependencies map[string][]string                   `json:"dependencies"`
	TimeoutSec   int                                   `json:"timeout_sec"`
	Readiness    map[string]hostShutdownReadinessProbe `json:"readiness,omitempty"`
}

func (p *projectHostShutdownProfile) validate() error {
	if p == nil || p.Dependencies == nil || p.TimeoutSec < 1 || p.TimeoutSec > 3600 {
		return fmt.Errorf("host shutdown requires explicit dependencies and bounded timeout")
	}
	for vmID, probe := range p.Readiness {
		if _, exists := p.Dependencies[vmID]; !exists {
			return fmt.Errorf("readiness VM must be in the host shutdown graph")
		}
		if err := probe.validate(); err != nil {
			return err
		}
	}
	return nil
}

func loadLegacyHostShutdown(raw json.RawMessage) (*projectHostShutdownProfile, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var profile *projectHostShutdownProfile
	if err := dec.Decode(&profile); err != nil || dec.Decode(new(any)) != io.EOF || profile == nil {
		return nil, fmt.Errorf("invalid legacy host shutdown profile")
	}
	if err := profile.validate(); err != nil {
		return nil, err
	}
	return profile, nil
}

func loadProjectVPC(path string, project *httpserver.ProjectProfile, node string, local, writableProject bool) (*projectVPCProfile, error) {
	if path == "" {
		return nil, nil
	}
	return nil, fmt.Errorf("host VPC profiles are unavailable in Developer Alpha")
}

func (p *projectVPCProfile) kernelNamespace(string, func() error, func(string) (os.FileInfo, error)) (uint64, error) {
	return 0, fmt.Errorf("host namespaces are unavailable in Developer Alpha")
}
