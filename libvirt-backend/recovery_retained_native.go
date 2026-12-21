//go:build cgo && libvirt

package libvirtbackend

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

type localRecoveryRetained struct {
	request recoveryRetainedRequest
	peer    *Backend
	mutate  bool
}

func openRecoveryRetainedTarget(r recoveryRetainedRequest, mutate bool) (recoveryRetainedNode, error) {
	var b *Backend
	var err error
	if mutate {
		b, err = Open("qemu:///system")
	} else {
		b, err = OpenReadOnly("qemu:///system")
	}
	if err != nil {
		return nil, err
	}
	host, err := b.HostUUID()
	if err != nil || host != r.Plan.Destination.HostUUID {
		b.Close()
		return nil, fmt.Errorf("retained target is not this local host")
	}
	return &localRecoveryRetained{r, b, mutate}, nil
}
func (n *localRecoveryRetained) Close() error { return n.peer.Close() }
func (n *localRecoveryRetained) Observe() (store.RecoveryRetainedTargetIntent, bool, error) {
	var out store.RecoveryRetainedTargetIntent
	host, err := n.peer.HostUUID()
	if err != nil || host != n.request.Plan.Destination.HostUUID {
		return out, false, fmt.Errorf("retained local host changed")
	}
	v := n.request.Binding.CurrentOwner.SourceVM
	observer := coldDefinitionNode{peer: n.peer}
	o, err := observer.Observe(v.LibvirtUUID, v.LibvirtName)
	if err != nil {
		return out, false, err
	}
	if !o.Present {
		return out, false, nil
	}
	// This also requires actual persistence and both boot flags, with no setters.
	if err = n.peer.ColdMigrateSourceBootGuard(v.LibvirtUUID); err != nil {
		return out, false, err
	}
	inventory, err := store.RecoveryRetainedInventorySHA(n.request.Binding, store.RecoveryProofSHA256Raw(o.XML))
	if err != nil {
		return out, false, err
	}
	out = store.RecoveryRetainedTargetIntent{Schema: 1, PlanSHA256: store.RestoreRecoveryPlanSHA256(n.request.Plan), HandoffSHA256: n.request.HandoffSHA256, InventorySHA256: inventory, LocalHostUUID: host, UUID: o.UUID, Name: o.Name, DomainXML: o.XML, DomainSHA256: store.RecoveryProofSHA256Raw(o.XML), State: o.State, Persistent: true, Autostart: o.Autostart, AutostartOnce: o.AutostartOnce}
	if err = out.ValidateScope(n.request.Plan, n.request.Binding, n.request.HandoffSHA256); err != nil {
		return out, false, err
	}
	return out, true, nil
}
func (n *localRecoveryRetained) UnregisterPreservingData(i store.RecoveryRetainedTargetIntent) error {
	if !n.mutate {
		return fmt.Errorf("retained observation is read-only")
	}
	actual, present, err := n.Observe()
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	if store.RecoveryProofSHA256(actual) != store.RecoveryProofSHA256(i) {
		return fmt.Errorf("retained target changed before unregister")
	}
	d, err := n.peer.Conn.LookupDomainByUUIDString(i.UUID)
	if err != nil {
		return err
	}
	defer d.Free()
	// Registration only. No destroy, disk/volume deletion, managed-save/snapshot/
	// checkpoint deletion or NVRAM removal. TPM is explicitly unsupported above.
	return d.UndefineFlags(libvirt.DOMAIN_UNDEFINE_KEEP_NVRAM)
}
