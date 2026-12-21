//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/vpc"
)

// RetiringPeers describes the original node policy only. No retired
// endpoint is admitted to the running journal or desired configuration.
type RetiringPeers struct {
	ALB      *vpc.ALBPeer      `json:"alb_peer,omitempty"`
	HTTP     []vpc.ALBPeer     `json:"alb_http_peers,omitempty"`
	Services []vpc.ServicePeer `json:"service_peers,omitempty"`
}

func (n *ProjectNetworkRuntime) ConfigurePeerWithdrawal(old *RetiringPeers) error {
	if old == nil {
		return nil
	}
	if n.albPeer != nil || len(n.albHTTPPeers)+len(n.servicePeers) > 0 || n.previousGatewayServices != nil || n.retiringPeers != nil || len(old.HTTP) > 7 || (old.ALB == nil && len(old.HTTP)+len(old.Services) == 0) {
		return fmt.Errorf("peer withdrawal needs an empty target and a single original peer set")
	}
	authority := n.profile.Authority()
	if old.ALB != nil && (old.ALB.SSH == 0 || old.ALB.Backend.Authority != authority || old.ALB.Validate(authority) != nil) {
		return fmt.Errorf("invalid retired ALB export")
	}
	for _, p := range old.HTTP {
		if p.SSH != 0 || p.Backend.Authority != authority || p.Validate(authority) != nil {
			return fmt.Errorf("invalid retired HTTP export")
		}
	}
	if err := vpc.ValidateServicePeers(authority, old.Services); err != nil {
		return err
	}
	n.retiringPeers = old
	return nil
}
