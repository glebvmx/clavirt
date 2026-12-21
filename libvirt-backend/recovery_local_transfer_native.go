//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

// Reuses SDK volume/runtime/network IO over a verified local connection. The
// metadata-only destination has no fabricated TLS endpoint and never enters a
// remote factory. No source filesystem path is interpreted as a local file.
type recoveryLocalTransfer struct {
	node    *coldDefinitionNode
	request recoveryNativeRequest
}

func openRecoveryLocalTransfer(r recoveryNativeRequest) (recoveryNativeTransferNode, error) {
	if err := r.Target.ValidateRecovery(r.Plan.OperationID, r.Plan, r.Binding, r.Inputs.Artifacts); err != nil {
		return nil, err
	}
	b, err := Open("qemu:///system")
	if err != nil {
		return nil, err
	}
	valid := false
	defer func() {
		if !valid {
			b.Close()
		}
	}()
	host, err := b.HostUUID()
	if err != nil || host != r.Plan.Destination.HostUUID {
		return nil, fmt.Errorf("recovery target is not this local host")
	}
	d := r.Plan.Destination
	resolved, err := filepath.EvalSymlinks(d.Root)
	if err != nil || resolved != d.Root {
		return nil, fmt.Errorf("recovery local root missing or symlinked")
	}
	st, err := os.Stat(d.Root)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("recovery local root unsafe")
	}
	identity, okOwner := st.Sys().(*syscall.Stat_t)
	if !okOwner || identity.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("recovery local root owner differs")
	}
	pool, err := b.Conn.LookupStoragePoolByName(d.Pool)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			pool.Free()
		}
	}()
	active, e := pool.IsActive()
	persistent, e2 := pool.IsPersistent()
	if e != nil || e2 != nil || !active || !persistent {
		return nil, fmt.Errorf("recovery pool is not active/persistent")
	}
	text, err := pool.GetXMLDesc(0)
	if err != nil {
		return nil, err
	}
	var spec struct {
		Type string `xml:"type,attr"`
		Path string `xml:"target>path"`
	}
	if xml.Unmarshal([]byte(text), &spec) != nil || spec.Type != "dir" || spec.Path != d.Root {
		return nil, fmt.Errorf("recovery local pool/root differ")
	}
	metadata := executor.ColdMigrateDestination{ColdMigrateNodeIdentity: executor.ColdMigrateNodeIdentity{ID: d.NodeID, HostUUID: d.HostUUID}, StoragePool: d.Pool, StorageRoot: d.Root}
	node := &coldDefinitionNode{peer: b, dest: metadata, pool: pool, uuid: host}
	valid, ok = true, true
	return &recoveryLocalTransfer{node, r}, nil
}
func (n *recoveryLocalTransfer) Close() error { return n.node.Close() }
func (n *recoveryLocalTransfer) peerScope() error {
	r := n.request
	var paths []string
	for _, f := range r.Target.Files {
		paths = append(paths, filepath.Join(r.Target.Root, f.Name))
	}
	_, err := n.node.peer.CheckLocalRestorePeerIsolation(context.Background(), r.Plan.Destination.HostUUID, r.Binding.CurrentOwner.SourceVM, paths)
	return err
}
func (n *recoveryLocalTransfer) Ready(networks []executor.ColdMigrateNetworkFact, text string, needed int64) error {
	if err := n.peerScope(); err != nil {
		return err
	}
	vm := n.request.Binding.CurrentOwner.SourceVM
	o, err := n.node.Observe(vm.LibvirtUUID, vm.LibvirtName)
	if err != nil {
		return err
	}
	if o.Present {
		domain, e := n.node.peer.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
		if e != nil {
			return e
		}
		persistent, e := domain.IsPersistent()
		domain.Free()
		if e != nil || !persistent {
			return fmt.Errorf("recovery target is not persistent")
		}
		if o.State != "shutoff" || o.Autostart || o.AutostartOnce {
			return fmt.Errorf("recovery target is not cold")
		}
		if err = store.CompareRestoreDefinitionXML(n.request.Target.DomainXML, o.XML); err != nil {
			return err
		}
	}
	if text != n.request.Target.DomainXML {
		return fmt.Errorf("recovery target XML repinned")
	}
	if err = n.node.CheckNetworks(networks); err != nil {
		return err
	}
	if err = n.node.CheckRuntime(text); err != nil {
		return err
	}
	if err = n.node.CheckCapacity(needed); err != nil {
		return err
	}
	return n.peerScope()
}
func (n *recoveryLocalTransfer) UploadFresh(ctx context.Context, vm, ns string, f executor.ColdMigrateTransferredFile, r io.Reader) error {
	if err := n.peerScope(); err != nil {
		return err
	}
	upload := &coldUploadNode{node: n.node}
	if err := upload.UploadFresh(ctx, vm, ns, f, r); err != nil {
		return err
	}
	return n.peerScope()
}
func (n *recoveryLocalTransfer) VerifyFile(name string, size int64, sha string) error {
	if err := n.peerScope(); err != nil {
		return err
	}
	if err := n.node.VerifyFile(name, size, sha); err != nil {
		return err
	}
	return n.peerScope()
}

func (n *recoveryLocalTransfer) ObserveRecoveryTarget() (executor.ColdMigrateDefinitionObservation, error) {
	v := n.request.Binding.CurrentOwner.SourceVM
	return n.node.Observe(v.LibvirtUUID, v.LibvirtName)
}
func (n *recoveryLocalTransfer) DefineRecoveryTarget(text string) (string, error) {
	return n.node.DefineOnly(text)
}
