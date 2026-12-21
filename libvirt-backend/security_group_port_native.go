//go:build cgo && libvirt && linux

package libvirtbackend

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"libvirt.org/go/libvirt"
)

// SGPortReader owns a separate read-only local libvirt connection, wired only by
// an opt-in private daemon profile and has no update/define/nft method.
type SGPortReader struct {
	mu      sync.Mutex
	core    sgPortReader
	backend *Backend
}
type nativeSGPortSource struct {
	backend             *Backend
	machineID, hostUUID string
	namespace           uint64
}

func sgNamespace() (uint64, error) {
	a, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return 0, err
	}
	b, err := os.Stat("/proc/1/ns/net")
	if err != nil {
		return 0, err
	}
	if !os.SameFile(a, b) {
		return 0, fmt.Errorf("SG reader requires host init network namespace")
	}
	st, ok := a.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("SG netns identity unavailable")
	}
	return st.Ino, nil
}

func NewSGPortReader(nodeID, machineID, hostUUID string) (*SGPortReader, error) {
	if nodeID == "" || machineID == "" || hostUUID == "" {
		return nil, fmt.Errorf("SG node/machine/host pins required")
	}
	ns, err := sgNamespace()
	if err != nil {
		return nil, err
	}
	b, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return nil, err
	}
	s := &nativeSGPortSource{backend: b, machineID: machineID, hostUUID: hostUUID, namespace: ns}
	if err = s.GuardHost(); err != nil {
		b.Close()
		return nil, err
	}
	return &SGPortReader{core: sgPortReader{nodeID: nodeID, hostUUID: hostUUID, source: s}, backend: b}, nil
}
func (r *SGPortReader) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.backend.Close()
}
func (r *SGPortReader) SecurityGroupPort(ctx context.Context, vm domain.VmRecord) (securitygroup.Binding, error) {
	if r == nil {
		return securitygroup.Binding{}, fmt.Errorf("SG reader missing")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.core.SecurityGroupPort(ctx, vm)
}

func (r *SGPortReader) IPReservationPort(ctx context.Context, vm domain.VmRecord) (securitygroup.Binding, error) {
	if r == nil {
		return securitygroup.Binding{}, fmt.Errorf("IP reservation reader missing")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.core.IPReservationPort(ctx, vm)
}

func (r *SGPortReader) CheckIPReservationPort(ctx context.Context, vm domain.VmRecord, g securitygroup.IPGrant, hostUUID string) error {
	if r == nil {
		return fmt.Errorf("IPAM power reader missing")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.core.CheckIPReservationPort(ctx, vm, g, hostUUID)
}

func (s *nativeSGPortSource) GuardHost() error {
	if s.backend == nil || s.backend.Conn == nil {
		return fmt.Errorf("SG reader connection closed")
	}
	m, err := os.ReadFile("/etc/machine-id")
	if err != nil || strings.TrimSpace(string(m)) != s.machineID {
		return fmt.Errorf("SG physical machine differs")
	}
	ns, err := sgNamespace()
	if err != nil || ns != s.namespace {
		return fmt.Errorf("SG host network namespace differs")
	}
	uuid, err := s.backend.HostUUID()
	if err != nil || !strings.EqualFold(uuid, s.hostUUID) {
		return fmt.Errorf("SG libvirt physical host differs")
	}
	return nil
}
func (s *nativeSGPortSource) Domain(uuid string) (sgDomainObservation, error) {
	var out sgDomainObservation
	d, err := s.backend.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return out, err
	}
	defer d.Free()
	out.UUID, err = d.GetUUIDString()
	if err != nil {
		return out, err
	}
	out.Name, err = d.GetName()
	if err != nil {
		return out, err
	}
	state, _, err := d.GetState()
	if err != nil {
		return out, err
	}
	out.Running = state == libvirt.DOMAIN_RUNNING
	out.Shutoff = state == libvirt.DOMAIN_SHUTOFF
	out.Persistent, err = d.IsPersistent()
	if err != nil {
		return out, err
	}
	out.ManagedSave, err = d.HasManagedSaveImage(0)
	if err != nil {
		return out, err
	}
	// Flags 0 is current live XML. Backend.GetXMLDesc intentionally returns
	// INACTIVE for cold migration and MUST NOT be used to identify a live tap.
	out.LiveXML, err = d.GetXMLDesc(0)
	if err != nil {
		return out, err
	}
	if out.Persistent {
		out.InactiveXML, err = d.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	}
	return out, err
}
func (s *nativeSGPortSource) Tap(dev string) (sgTapObservation, error) {
	var out sgTapObservation
	if !sgTapName.MatchString(dev) {
		return out, fmt.Errorf("SG target name invalid")
	}
	iface, err := net.InterfaceByName(dev)
	if err != nil {
		return out, err
	}
	out.IfIndex = iface.Index
	root := filepath.Join("/sys/class/net", dev)
	out.SysfsPath, err = filepath.EvalSymlinks(root)
	if err != nil {
		return out, err
	}
	read := func(name string) (uint64, error) {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return 0, err
		}
		return strconv.ParseUint(strings.TrimSpace(string(b)), 0, 64)
	}
	idx, err := read("ifindex")
	if err != nil || idx != uint64(iface.Index) {
		return out, fmt.Errorf("SG tap ifindex differs")
	}
	link, err := read("iflink")
	if err != nil {
		return out, err
	}
	out.IfLink = int(link)
	out.TunFlags, err = read("tun_flags")
	if err != nil {
		return out, err
	}
	out.Namespace, err = sgNamespace()
	return out, err
}
