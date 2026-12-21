//go:build cgo && libvirt && linux

package libvirtbackend

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

func (r *SGPortReader) LinkColdSnapshot(ctx context.Context, vm domain.VmRecord, tap string) (securitygroup.LinkColdObservation, error) {
	var out securitygroup.LinkColdObservation
	if r == nil {
		return out, fmt.Errorf("cold native reader absent")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if !sgTapName.MatchString(tap) || vm.NodeID != r.core.nodeID {
		return out, fmt.Errorf("cold original node/tap differs")
	}
	if err := r.core.source.GuardHost(); err != nil {
		return out, err
	}
	a, err := r.core.source.Domain(vm.LibvirtUUID)
	if err != nil {
		return out, err
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if a.UUID != vm.LibvirtUUID || a.Name != name || !a.Shutoff || a.Running || !a.Persistent || a.ManagedSave {
		return out, fmt.Errorf("cold persistent shutoff without saved runtime required")
	}
	d, err := r.backend.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return out, err
	}
	defer d.Free()
	auto, err := d.GetAutostart()
	if err != nil {
		return out, err
	}
	once, err := d.GetAutostartOnce()
	if err != nil {
		return out, err
	}
	if auto || once {
		return out, fmt.Errorf("cold autostart must remain disabled")
	}
	_, err = os.Lstat(filepath.Join("/sys/class/net", tap))
	if !os.IsNotExist(err) {
		return out, fmt.Errorf("original cold TAP must be absent")
	}
	b, err := r.core.source.Domain(vm.LibvirtUUID)
	if err != nil || a != b {
		return out, fmt.Errorf("cold native state changed")
	}
	if err = r.core.source.GuardHost(); err != nil {
		return out, err
	}
	return securitygroup.LinkColdObservation{UUID: a.UUID, Name: a.Name, PersistentSHA256: sgXMLHash(a.InactiveXML), Shutoff: true, Persistent: true, NoManagedSave: true, NoAutostart: true, NoAutostartOnce: true, TapAbsent: true}, nil
}

type nativeSGLinkCold struct {
	reader  *SGPortReader
	backend *Backend
}

func openSGLinkColdNative(p securitygroup.ServerProfile, g securitygroup.LinkColdProfile) (sgLinkColdNative, error) {
	scope, err := p.Digest()
	if err != nil || g.Validate() != nil || scope != g.OriginalScopeSHA256 {
		return nil, fmt.Errorf("cold native scope differs")
	}
	selfProfile := p
	selfProfile.WorkerSHA256 = g.WorkerSHA256
	f, err := openSGLinkSelf(selfProfile)
	if err != nil {
		return nil, err
	}
	f.Close()
	r, err := NewSGPortReader(p.NodeID, p.MachineID, p.HostUUID)
	if err != nil {
		return nil, err
	}
	b, err := Open("qemu:///system")
	if err != nil {
		r.Close()
		return nil, err
	}
	host, err := b.HostUUID()
	if err != nil || host != p.HostUUID {
		r.Close()
		b.Close()
		return nil, fmt.Errorf("cold native writer host differs")
	}
	return &nativeSGLinkCold{r, b}, nil
}
func (n *nativeSGLinkCold) Close() error { n.reader.Close(); return n.backend.Close() }
func (n *nativeSGLinkCold) Snapshot(ctx context.Context, p store.SecurityGroupLinkPlan) (securitygroup.LinkSnapshot, error) {
	return n.reader.LinkSnapshot(ctx, p.VM)
}
func (n *nativeSGLinkCold) ColdSnapshot(ctx context.Context, p store.SecurityGroupLinkPlan) (securitygroup.LinkColdObservation, error) {
	return n.reader.LinkColdSnapshot(ctx, p.VM, p.Before.Binding.Device)
}
func (n *nativeSGLinkCold) Stop(p store.SecurityGroupLinkColdPlan) error {
	if err := n.reader.core.source.GuardHost(); err != nil {
		return err
	}
	d, err := n.backend.Conn.LookupDomainByUUIDString(p.Original.VM.LibvirtUUID)
	if err != nil {
		return err
	}
	defer d.Free()
	name, err := d.GetName()
	if err != nil || name != p.Before.Binding.Name {
		return fmt.Errorf("cold native domain name differs")
	}
	auto, err := d.GetAutostart()
	if err != nil {
		return err
	}
	once, err := d.GetAutostartOnce()
	if err != nil {
		return err
	}
	if auto || once {
		return fmt.Errorf("cold native autostart differs")
	}
	active, err := d.IsActive()
	if err != nil || !active {
		return fmt.Errorf("cold native VM must still be active")
	}
	saved, err := d.HasManagedSaveImage(0)
	if err != nil || saved {
		return fmt.Errorf("cold native saved runtime unsupported")
	}
	current, err := n.reader.LinkSnapshot(context.Background(), p.Original.VM)
	if err != nil || current != p.Before {
		return fmt.Errorf("cold native final exact preimage differs")
	}
	// Same closing primitive as ordinary API stop. No undefine, save, XML update,
	// storage mutation, retry, connect or persistent configuration change.
	return d.Destroy()
}
