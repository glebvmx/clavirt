//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

type recoveryLocalResolver struct {
	request  recoveryResolutionRequest
	peer     *Backend
	metadata *coldDefinitionNode
	transfer *recoveryLocalTransfer
}

func openRecoveryLocalResolver(r recoveryResolutionRequest) (recoveryNativeResolverNode, error) {
	if r.Mode != store.RestoreAbort && r.Mode != store.RestoreComplete {
		return nil, fmt.Errorf("invalid recovery resolver direction")
	}
	if r.Mode == store.RestoreComplete && (r.Inputs == nil || r.Target == nil) {
		return nil, fmt.Errorf("missing recovery completion scope")
	}
	if err := r.Plan.Validate(r.Plan.OperationID, r.Binding); err != nil {
		return nil, err
	}
	if r.Mode == store.RestoreComplete {
		n, err := openRecoveryLocalTransfer(recoveryNativeRequest{r.Plan, r.Binding, *r.Inputs, *r.Target})
		if err != nil {
			return nil, err
		}
		x := n.(*recoveryLocalTransfer)
		return &recoveryLocalResolver{request: r, peer: x.node.peer, metadata: x.node, transfer: x}, nil
	}
	b, err := Open("qemu:///system")
	if err != nil {
		return nil, err
	}
	id, err := b.HostUUID()
	if err != nil || id != r.Plan.Destination.HostUUID {
		b.Close()
		return nil, fmt.Errorf("recovery abort not this local host")
	}
	d := r.Plan.Destination
	metadata := &coldDefinitionNode{peer: b, dest: executor.ColdMigrateDestination{ColdMigrateNodeIdentity: executor.ColdMigrateNodeIdentity{ID: d.NodeID, HostUUID: d.HostUUID}, StorageRoot: d.Root, StoragePool: d.Pool}, uuid: id}
	return &recoveryLocalResolver{request: r, peer: b, metadata: metadata}, nil
}
func (n *recoveryLocalResolver) Close() error {
	if n.transfer != nil {
		return n.transfer.Close()
	}
	return n.peer.Close()
}
func (n *recoveryLocalResolver) ObserveRecoveryTarget() (executor.ColdMigrateDefinitionObservation, error) {
	v := n.request.Binding.CurrentOwner.SourceVM
	return n.metadata.Observe(v.LibvirtUUID, v.LibvirtName)
}
func (n *recoveryLocalResolver) CheckOwnedCold() error {
	if n.request.Target == nil || n.request.Intent == nil {
		return fmt.Errorf("recovery has no owned definition")
	}
	o, err := n.ObserveRecoveryTarget()
	if err != nil {
		return err
	}
	v := n.request.Binding.CurrentOwner.SourceVM
	if !o.Present || o.UUID != v.LibvirtUUID || o.Name != v.LibvirtName || o.State != "shutoff" || o.Autostart || o.AutostartOnce {
		return fmt.Errorf("recovery target not exact cold owner")
	}
	if err = store.CompareRestoreDefinitionXML(n.request.Target.DomainXML, o.XML); err != nil {
		return err
	}
	d, err := n.peer.Conn.LookupDomainByUUIDString(v.LibvirtUUID)
	if err != nil {
		return err
	}
	persistent, err := d.IsPersistent()
	d.Free()
	if err != nil || !persistent {
		return fmt.Errorf("recovery target not persistent")
	}
	paths := []string{}
	for _, f := range n.request.Target.Files {
		paths = append(paths, filepath.Join(n.request.Target.Root, f.Name))
	}
	_, err = n.peer.CheckLocalRestorePeerIsolation(context.Background(), n.request.Plan.Destination.HostUUID, v, paths)
	return err
}
func (n *recoveryLocalResolver) VerifyCompletion(networks []executor.ColdMigrateNetworkFact) error {
	if n.transfer == nil {
		return fmt.Errorf("recovery completion transport absent")
	}
	if err := n.transfer.Ready(networks, n.request.Target.DomainXML, 0); err != nil {
		return err
	}
	for _, f := range n.request.Target.Files {
		if err := n.transfer.VerifyFile(f.Name, f.Bytes, f.SHA256); err != nil {
			return err
		}
	}
	return n.CheckOwnedCold()
}
func (n *recoveryLocalResolver) UndefineOwned() error {
	if err := n.CheckOwnedCold(); err != nil {
		return err
	}
	v := n.request.Binding.CurrentOwner.SourceVM
	d, err := n.peer.Conn.LookupDomainByUUIDString(v.LibvirtUUID)
	if err != nil {
		return err
	}
	defer d.Free()
	// No managed-save/snapshot/checkpoint/TPM removal flags; DATA volumes are
	// untouched. KEEP_NVRAM preserves firmware data as well as regular disks.
	return d.UndefineFlags(libvirt.DOMAIN_UNDEFINE_KEEP_NVRAM)
}
