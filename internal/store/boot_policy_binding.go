package store

import "github.com/glebvmx/clavirt/internal/domain"

// Immutable native boot-policy intent, shared by executor and parent journal proof.
type BootPolicyBinding struct {
	ProfileSHA256   string         `json:"profile_sha256"`
	VMID            string         `json:"vm_id"`
	UUID            string         `json:"uuid"`
	Name            string         `json:"name"`
	NodeID          string         `json:"node_id"`
	HostUUID        string         `json:"host_uuid"`
	ExpectedVersion int            `json:"expected_version"`
	BeforeXMLSHA256 string         `json:"before_xml_sha256"`
	State           domain.VmState `json:"state"`
	BeforeAutostart bool           `json:"before_autostart"`
	Autostart       bool           `json:"autostart"`
}
