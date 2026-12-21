package securitygroup

import (
	"fmt"
	"reflect"
)

// ValidateRebind permits only a new closed TAP for the same sole default-deny
// participant. It grants neither an allow rule, membership change nor power.
func ValidateRebind(before Policy, old []Binding, desired Policy, current []Binding) error {
	a, err := Compile(before)
	if err != nil {
		return err
	}
	b, err := Compile(desired)
	if err != nil {
		return err
	}
	if len(old) != 1 || len(current) != 1 || len(a.Policy.Ports) != 1 || len(b.Policy.Ports) != 1 {
		return fmt.Errorf("rebind requires sole existing participant")
	}
	for _, g := range a.Policy.Groups {
		if len(g.Ingress) != 0 || len(g.Egress) != 0 {
			return fmt.Errorf("rebind requires default deny")
		}
	}
	x, y := old[0], current[0]
	if !x.LinkDown || !y.LinkDown || y.Version <= x.Version || x.Device == y.Device || x.IfIndex == y.IfIndex || x.IfIndex < 1 || y.IfIndex < 1 {
		return fmt.Errorf("rebind requires distinct closed replacement TAP and newer VM version")
	}
	x.Version, x.Device, x.IfIndex = y.Version, y.Device, y.IfIndex
	if x != y {
		return fmt.Errorf("rebind VM/port owner differs")
	}
	p := a.Policy.Ports[0]
	if p.ID != old[0].VMID || p.Device != old[0].Device || p.MAC != old[0].MAC || p.IPv4 != old[0].IPv4 {
		return fmt.Errorf("rebind old policy/binding differs")
	}
	a.Policy.Ports[0].Device = y.Device
	if !reflect.DeepEqual(a.Policy, b.Policy) {
		return fmt.Errorf("rebind cannot change logical policy or membership")
	}
	return nil
}
