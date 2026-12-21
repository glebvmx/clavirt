package executor

import (
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
)

// ObservePowerVM uses the current journal owner and configured UUID binding
// without claiming an operation, reconciling the journal, or changing a domain.
// A caller snapshot cannot authorize a former node or an observation spanning
// an ownership/version change. No journal lock is held across backend RPCs.
func (e *Executor) ObservePowerVM(vm domain.VmRecord) (host.Snapshot, error) {
	if err := e.checkPowerObservationVM(vm); err != nil {
		return host.Snapshot{}, err
	}
	node, err := e.acquirePowerNode(vm)
	if err != nil {
		return host.Snapshot{}, err
	}
	defer node.release()
	if err := e.checkPowerObservationVM(vm); err != nil {
		return host.Snapshot{}, err
	}
	obs, err := node.Runtime.Inspect(vm.Name, vm.LibvirtUUID)
	if err != nil {
		return host.Snapshot{}, err
	}
	if vm.LibvirtUUID == "" || obs.UUID != vm.LibvirtUUID || obs.Name != vm.Name || (obs.State != "running" && obs.State != "shutoff") {
		return host.Snapshot{}, &policy.Error{Code: domain.CodeUnknownState, Message: "power observation identity/state unavailable"}
	}
	if err := e.checkPowerObservationVM(vm); err != nil {
		return host.Snapshot{}, err
	}
	return obs, nil
}

func (e *Executor) checkPowerObservationVM(vm domain.VmRecord) error {
	if e == nil || e.Store == nil {
		return &policy.Error{Code: domain.CodeUnknownState, Message: "power observation journal unavailable"}
	}
	current, err := e.Store.GetVM(vm.VmID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, vm) {
		return &policy.Error{Code: domain.CodeOCC, Message: "power observation VM snapshot changed"}
	}
	return nil
}
