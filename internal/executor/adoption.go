package executor

import (
	"fmt"
	"regexp"
)

// AdoptionProfile is private daemon configuration, never an HTTP request.
// It grants enrollment/import and power only for exact local UUID/name pairs.
type AdoptionProfile struct {
	NodeID   string             `json:"node_id"`
	HostUUID string             `json:"host_uuid"`
	VMs      []AdoptionIdentity `json:"vms"`
}

type AdoptionIdentity struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

var adoptionName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func (p AdoptionProfile) Validate() error {
	u, err := ParseAllowHostMutateUUID(p.HostUUID)
	if err != nil || u != p.HostUUID || u == "00000000-0000-0000-0000-000000000000" || !adoptionName.MatchString(p.NodeID) || len(p.VMs) == 0 || len(p.VMs) > 64 {
		return fmt.Errorf("invalid adoption host/node/VM count")
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, v := range p.VMs {
		u, err := ParseAllowHostMutateUUID(v.UUID)
		if err != nil || u != v.UUID || u == "00000000-0000-0000-0000-000000000000" || !adoptionName.MatchString(v.Name) || ids[u] || names[v.Name] {
			return fmt.Errorf("invalid or duplicate adoption identity")
		}
		// Reserved guest A is outside production adoption; historical deny remains.
		if u == ReservedALibvirtUUID || v.Name == "reserved-a" || (u == DemoLibvirtUUID && v.Name != DemoName) || (v.Name == DemoName && u != DemoLibvirtUUID) {
			return fmt.Errorf("reserved adoption identity")
		}
		for id, name := range neighborLibvirtUUID {
			if (u == id || v.Name == name) && (u != id || v.Name != name) {
				return fmt.Errorf("production adoption identity mismatch")
			}
		}
		ids[u], names[v.Name] = true, true
	}
	return nil
}

// ConfigureAdoption copies the grant after local host identity verification.
// Destructive, provisioning, backup and migration grants remain unchanged.
func (e *Executor) ConfigureAdoption(p AdoptionProfile, hostUUID string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if e == nil || !e.DenyHostMutate || e.ImportSource == nil || e.ImportSource.NodeID != p.NodeID || hostUUID != p.HostUUID || len(e.AllowEnrollUUID) != 0 || len(e.AllowHostMutateUUID) != 0 || len(e.adoptionNames) != 0 {
		return fmt.Errorf("adoption requires matching local identity and exclusive grants")
	}
	e.adoptionNames = map[string]string{}
	e.AllowEnrollUUID, e.AllowHostMutateUUID = map[string]struct{}{}, map[string]struct{}{}
	for _, v := range p.VMs {
		e.adoptionNames[v.UUID] = v.Name
		e.AllowEnrollUUID[v.UUID], e.AllowHostMutateUUID[v.UUID] = struct{}{}, struct{}{}
	}
	e.ImportSource.AllowMachinePartition = true
	e.ImportSource.AllowAdoptionResources = true
	return nil
}

func (e *Executor) enrollmentForbidden(id string) bool {
	_, forbidden := neighborLibvirtUUID[id]
	return forbidden && (e == nil || e.adoptionNames[id] == "")
}

func (e *Executor) enrollmentNameAllowed(id, name string) bool {
	if e != nil && len(e.adoptionNames) != 0 {
		return name != "" && e.adoptionNames[id] == name
	}
	return enrollNameAllowed(id, name)
}
