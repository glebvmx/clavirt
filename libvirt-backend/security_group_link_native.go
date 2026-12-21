//go:build cgo && libvirt && linux

package libvirtbackend

import (
	"context"
	"fmt"
	"sync"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

func (r *SGPortReader) LinkSnapshot(ctx context.Context, vm domain.VmRecord) (securitygroup.LinkSnapshot, error) {
	if r == nil {
		return securitygroup.LinkSnapshot{}, fmt.Errorf("native link reader missing")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.core.LinkSnapshot(ctx, vm)
}

type nativeSGLink struct {
	mu       sync.Mutex
	reader   *SGPortReader
	backend  *Backend
	vm       domain.VmRecord
	plan     store.SecurityGroupLinkPlan
	fragment string
}

func openSGLinkNative(p securitygroup.ServerProfile) (sgLinkNative, error) {
	self, err := openSGLinkSelf(p)
	if err != nil {
		return nil, err
	}
	self.Close()
	reader, err := NewSGPortReader(p.NodeID, p.MachineID, p.HostUUID)
	if err != nil {
		return nil, err
	}
	backend, err := Open("qemu:///system")
	if err != nil {
		reader.Close()
		return nil, err
	}
	id, err := backend.HostUUID()
	if err != nil || id != p.HostUUID {
		backend.Close()
		reader.Close()
		return nil, fmt.Errorf("native link write backend differs")
	}
	return &nativeSGLink{reader: reader, backend: backend}, nil
}
func (n *nativeSGLink) Close() error { n.reader.Close(); return n.backend.Close() }
func (n *nativeSGLink) Snapshot(ctx context.Context, p store.SecurityGroupLinkPlan) (securitygroup.LinkSnapshot, error) {
	return n.reader.LinkSnapshot(ctx, p.VM)
}
func (n *nativeSGLink) Fragment(p store.SecurityGroupLinkPlan) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.vm = p.VM
	n.plan = p
	if err := n.reader.core.source.GuardHost(); err != nil {
		return "", err
	}
	d, err := n.backend.Conn.LookupDomainByUUIDString(p.VM.LibvirtUUID)
	if err != nil {
		return "", err
	}
	defer d.Free()
	name, err := d.GetName()
	if err != nil || name != p.Before.Binding.Name {
		return "", fmt.Errorf("native link write domain name differs")
	}
	raw, err := d.GetXMLDesc(0)
	if err != nil {
		return "", err
	}
	fragment, err := sgLinkFragment(raw, p.VM, p.Before, p.Request.DesiredDown())
	if err == nil {
		n.fragment = fragment
	}
	return fragment, err
}
func (n *nativeSGLink) UpdateLive(fragment string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.vm.LibvirtUUID == "" || fragment != n.fragment || fragment == "" {
		return fmt.Errorf("native link fragment not prepared")
	}
	if err := n.reader.core.source.GuardHost(); err != nil {
		return err
	}
	current, err := n.reader.LinkSnapshot(context.Background(), n.vm)
	if err != nil || current != n.plan.Before {
		return fmt.Errorf("native link final preimage differs")
	}
	d, err := n.backend.Conn.LookupDomainByUUIDString(n.vm.LibvirtUUID)
	if err != nil {
		return err
	}
	defer d.Free()
	name, err := d.GetName()
	if err != nil || name != n.plan.Before.Binding.Name {
		return fmt.Errorf("native link final domain differs")
	}
	raw, err := d.GetXMLDesc(0)
	if err != nil || sgXMLHash(raw) != n.plan.Before.LiveSHA256 {
		return fmt.Errorf("native link final XML differs")
	}
	// No retry, CONFIG, FORCE or persistent definition. The mutex remains held.
	return d.UpdateDeviceFlags(fragment, libvirt.DOMAIN_DEVICE_MODIFY_LIVE)
}
