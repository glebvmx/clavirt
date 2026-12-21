package securitygroup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
)

// ServerProfile is private operator configuration, never a client request.
// Schema1 grants reservation and closed-port policy only. Schema2 additionally
// binds exact native port IDs and the running worker ELF SHA256.
type ServerProfile struct {
	Schema       int       `json:"schema"`
	Environment  string    `json:"environment"`
	NodeID       string    `json:"node_id"`
	MachineID    string    `json:"machine_id"`
	HostUUID     string    `json:"host_uuid"`
	Journal      string    `json:"journal"`
	Namespace    uint64    `json:"network_namespace"`
	NFTSHA256    string    `json:"nft_sha256"`
	WorkerSHA256 string    `json:"worker_sha256,omitempty"`
	Grants       []IPGrant `json:"reservations"`
	PortVMIDs    []string  `json:"port_vm_ids,omitempty"`
	PolicyVMIDs  []string  `json:"policy_vm_ids"`
}

var profileMachine = regexp.MustCompile(`^[0-9a-f]{32}$`)
var profileHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (p ServerProfile) Validate() error {
	if (p.Schema != 1 && p.Schema != 2) || (p.Environment != "stage" && p.Environment != "prod") || !ipID.MatchString(p.NodeID) || !profileMachine.MatchString(p.MachineID) || !ipUUID.MatchString(p.HostUUID) || p.HostUUID == "00000000-0000-0000-0000-000000000000" || !filepath.IsAbs(p.Journal) || filepath.Clean(p.Journal) != p.Journal || p.Journal == "/" || p.Namespace == 0 || !profileHash.MatchString(p.NFTSHA256) {
		return fmt.Errorf("explicit canonical SG environment/node/host/journal/netns/nft pins required")
	}
	if err := ValidateIPGrants(p.Grants); err != nil {
		return err
	}
	ids := map[string]bool{}
	for _, g := range p.Grants {
		if g.NodeID != p.NodeID {
			return fmt.Errorf("SG grant node differs")
		}
		ids[g.VMID] = true
	}
	seen := map[string]bool{}
	for _, id := range p.PolicyVMIDs {
		if !ids[id] || seen[id] {
			return fmt.Errorf("SG policy VM must have one exact static grant")
		}
		seen[id] = true
	}
	if p.Schema == 1 && (len(p.PortVMIDs) != 0 || p.WorkerSHA256 != "") || p.Schema == 2 && (len(p.PortVMIDs) == 0 || !profileHash.MatchString(p.WorkerSHA256)) {
		return fmt.Errorf("native port grant requires explicit schema2")
	}
	ports := map[string]bool{}
	for _, id := range p.PortVMIDs {
		if !seen[id] || ports[id] {
			return fmt.Errorf("native port grant must be a unique policy member")
		}
		ports[id] = true
	}
	return nil
}
func (p ServerProfile) Digest() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	p.Grants = append([]IPGrant{}, p.Grants...)
	p.PolicyVMIDs = append([]string{}, p.PolicyVMIDs...)
	p.PortVMIDs = append([]string{}, p.PortVMIDs...)
	sort.Slice(p.Grants, func(i, j int) bool { return p.Grants[i].VMID < p.Grants[j].VMID })
	sort.Strings(p.PolicyVMIDs)
	sort.Strings(p.PortVMIDs)
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
