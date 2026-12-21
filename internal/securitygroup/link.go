package securitygroup

import (
	"fmt"
	"strings"
)

type LinkRequest struct {
	VMID          string `json:"vm_id"`
	Version       int    `json:"expected_version"`
	PolicyVersion int    `json:"expected_policy_version"`
	Token         string `json:"client_token"`
	Action        string `json:"action"`
}

func (r LinkRequest) Validate() error {
	if !ipID.MatchString(r.VMID) || r.Version < 1 || r.PolicyVersion < 1 || len(r.Token) == 0 || len(r.Token) > 256 || (r.Action != "connect" && r.Action != "disconnect") {
		return fmt.Errorf("explicit VM/policy versions, token and connect/disconnect required")
	}
	return nil
}
func (r LinkRequest) DesiredDown() bool { return r.Action == "disconnect" }

// LinkSnapshot comes only from a native reader. StableSHA256 covers the full
// live XML except this one NIC's link field; persistent XML must remain exact.
// New network-type snapshots additionally bind the complete XML excluding the
// runtime source port UUID, which libvirt reallocates on a network NIC update.
// Omitted fields preserve legacy plan JSON/digests and strict recovery semantics.
type LinkSnapshot struct {
	Binding          Binding `json:"binding"`
	LiveSHA256       string  `json:"live_sha256"`
	PersistentSHA256 string  `json:"persistent_sha256"`
	StableSHA256     string  `json:"stable_sha256"`
	RuntimePortID    string  `json:"runtime_port_id,omitempty"`
	PortStableSHA256 string  `json:"port_stable_sha256,omitempty"`
}

func (s LinkSnapshot) Validate() error {
	if !profileHash.MatchString(s.LiveSHA256) || !profileHash.MatchString(s.PersistentSHA256) || !profileHash.MatchString(s.StableSHA256) || s.Binding.IfIndex < 1 || s.Binding.Device == "" {
		return fmt.Errorf("complete native link snapshot required")
	}
	if s.RuntimePortID != "" || s.PortStableSHA256 != "" {
		if !strings.HasPrefix(s.Binding.Network, "network:") || !ipUUID.MatchString(s.RuntimePortID) || s.RuntimePortID == "00000000-0000-0000-0000-000000000000" || !profileHash.MatchString(s.PortStableSHA256) {
			return fmt.Errorf("complete native network-port fingerprint required")
		}
	}
	return nil
}
func (s LinkSnapshot) Matches(before LinkSnapshot, down bool) bool {
	if s.Validate() != nil || before.Validate() != nil || s.PersistentSHA256 != before.PersistentSHA256 || s.Binding.LinkDown != down {
		return false
	}
	if before.PortStableSHA256 != "" {
		if s.PortStableSHA256 != before.PortStableSHA256 {
			return false
		}
	} else if s.StableSHA256 != before.StableSHA256 {
		return false // legacy plan has no port-independent preimage; never infer one
	}
	a, b := s.Binding, before.Binding
	a.LinkDown = false
	b.LinkDown = false
	return a == b
}
