package libvirtbackend

import (
	_ "embed"
	"encoding/xml"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
)

//go:embed guest_dns.py
var guestDNSScript string

// Both descriptions must bind exactly one interface to the VM's journaled
// MAC and owned network. No guest command or path is selected by the caller.
func checkGuestDNSXML(vm domain.VmRecord, inactive, live string) error {
	if vm.LibvirtUUID == "" || vm.Name == "" || vm.Mac == "" || vm.NetworkName == "" {
		return fmt.Errorf("incomplete DNS guest binding")
	}
	for index, raw := range []string{inactive, live} {
		var guest copyGuest
		if err := xml.Unmarshal([]byte(raw), &guest); err != nil || guest.UUID != vm.LibvirtUUID || guest.Name != vm.Name {
			return fmt.Errorf("DNS guest domain identity differs")
		}
		matches := 0
		for _, nic := range guest.NICs {
			if nic.MAC.Address == vm.Mac && nic.Type == "network" && nic.Source.Network == vm.NetworkName && (index == 0 || nic.Link.State != "down") {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("DNS guest network binding differs")
		}
	}
	return nil
}
