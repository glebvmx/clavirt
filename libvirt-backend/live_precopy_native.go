//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"fmt"
	"reflect"
	"sync"

	"libvirt.org/go/libvirt"
)

// Fixed selected pre-copy shape; never accept flags from caller/API/profile.
// Source definition and all source DATA remain retained, with auto boot OFF.
const nativePrecopyFlags = libvirt.MIGRATE_LIVE | libvirt.MIGRATE_PERSIST_DEST | libvirt.MIGRATE_NON_SHARED_DISK | libvirt.MIGRATE_CHANGE_PROTECTION | libvirt.MIGRATE_TLS

func nativePrecopyParameters(c livePrecopyCall) *libvirt.DomainMigrateParameters {
	return &libvirt.DomainMigrateParameters{
		URISet: true, URI: c.MigrationURI,
		DestNameSet: true, DestName: c.Name,
		DestXMLSet: true, DestXML: c.DestinationXML,
		PersistXMLSet: true, PersistXML: c.DestinationXML,
		ListenAddressSet: true, ListenAddress: c.ListenAddress,
		MigrateDisksSet: true, MigrateDisks: []string{c.DiskTarget},
		DisksPortSet: true, DisksPort: c.DisksPort,
		TLSDestinationSet: true, TLSDestination: c.TLSDestination,
	}
}

type nativePrecopySession struct {
	plan                livePrecopyPlan
	source, destination *Backend
	receivingMu         sync.Mutex
	migrationAttempted  bool
	receivingAttempted  bool
	receiving           *livePrecopyReceived
	hostQualified       bool
}

// The explicit stage worker supplies the complete qualifier and original owner
// guard. Opening RW handles alone is never migration authority.
func openNativePrecopy(p livePrecopyPlan) (livePrecopySession, error) {
	if _, err := p.call(); err != nil {
		return nil, err
	}
	if err := p.Nodes.Destination.CheckPKI(); err != nil {
		return nil, err
	}
	source, err := Open("qemu:///system")
	if err != nil {
		return nil, err
	}
	destination, err := Open(p.Nodes.Destination.URI())
	if err != nil {
		source.Close()
		return nil, err
	}
	n := &nativePrecopySession{plan: p, source: source, destination: destination}
	sourceHost, err := source.HostUUID()
	if err != nil || sourceHost != p.Nodes.Source.HostUUID {
		n.Close()
		return nil, fmt.Errorf("native source host differs")
	}
	destHost, err := destination.HostUUID()
	if err != nil || destHost != p.Nodes.Destination.HostUUID {
		n.Close()
		return nil, fmt.Errorf("native destination host differs")
	}
	secure, err := destination.Conn.IsSecure()
	if err != nil || !secure {
		n.Close()
		return nil, fmt.Errorf("native destination transport not secure")
	}
	encrypted, err := destination.Conn.IsEncrypted()
	if err != nil || !encrypted {
		n.Close()
		return nil, fmt.Errorf("native destination transport not encrypted")
	}
	return n, nil
}
func (n *nativePrecopySession) Close() error {
	if n.receiving != nil {
		_ = n.receiving.node.Close()
	}
	e := n.destination.Close()
	s := n.source.Close()
	if e != nil {
		return e
	}
	return s
}

// Do not convert libvirt's "domain is not running" error into JOB_NONE.
// Inactive domain jobs are explicitly unqueryable; readiness needs the complete
// qualifier's separate original-intent/single-writer/process reconciliation.
func nativePrecopyJobView(active, shutoff bool, read func() (*libvirt.DomainJobInfo, error)) (bool, bool, error) {
	if !active && shutoff {
		return false, true, nil
	}
	if !active || shutoff || read == nil {
		return false, false, fmt.Errorf("native job metadata state unknown")
	}
	job, err := read()
	if err != nil || job == nil {
		return false, false, fmt.Errorf("native active job metadata unknown")
	}
	return job.Type == libvirt.DOMAIN_JOB_NONE, false, nil
}
func nativePrecopyGuestView(b *Backend, p livePrecopyPlan, source bool) (livePrecopyGuest, error) {
	var v livePrecopyGuest
	d, err := b.Conn.LookupDomainByUUIDString(p.VM.LibvirtUUID)
	if err != nil {
		return v, err
	}
	defer d.Free()
	v.UUID, err = d.GetUUIDString()
	if err != nil {
		return v, err
	}
	v.Name, err = d.GetName()
	if err != nil {
		return v, err
	}
	named, err := b.Conn.LookupDomainByName(p.VM.LibvirtName)
	if err != nil {
		return v, err
	}
	namedUUID, err := named.GetUUIDString()
	named.Free()
	if err != nil || namedUUID != p.VM.LibvirtUUID {
		return v, fmt.Errorf("native domain name collision")
	}
	v.Active, err = d.IsActive()
	if err != nil {
		return v, err
	}
	state, _, err := d.GetState()
	if err != nil {
		return v, err
	}
	v.Running = state == libvirt.DOMAIN_RUNNING
	v.Shutoff = state == libvirt.DOMAIN_SHUTOFF
	v.Persistent, err = d.IsPersistent()
	if err != nil {
		return v, err
	}
	v.Autostart, v.AutostartOnce, err = readMigrationBootFlags(b.Conn.GetLibVersion, d.GetAutostart, d.GetAutostartOnce)
	if err != nil {
		return v, err
	}
	v.ManagedSave, err = d.HasManagedSaveImage(0)
	if err != nil {
		return v, err
	}
	v.JobNone, v.InactiveJobUnqueryable, err = nativePrecopyJobView(v.Active, v.Shutoff, d.GetJobInfo)
	if err != nil {
		return v, err
	}
	flags := libvirt.DOMAIN_XML_INACTIVE
	if source {
		flags = libvirt.DOMAIN_XML_SECURE | libvirt.DOMAIN_XML_MIGRATABLE
	}
	text, err := d.GetXMLDesc(flags)
	if err != nil {
		return v, err
	}
	v.XMLSHA256 = livePrecopyHash(text)
	if source {
		persistent, err := d.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
		if err != nil {
			return v, err
		}
		v.PersistentXMLSHA256 = livePrecopyHash(persistent)
	}
	return v, nil
}
func (n *nativePrecopySession) Observe() (livePrecopyObservation, error) {
	var o livePrecopyObservation
	var err error
	o.SourceHostUUID, err = n.source.HostUUID()
	if err != nil {
		return o, err
	}
	o.DestinationHostUUID, err = n.destination.HostUUID()
	if err != nil {
		return o, err
	}
	o.Secure, err = n.destination.Conn.IsSecure()
	if err != nil {
		return o, err
	}
	o.Encrypted, err = n.destination.Conn.IsEncrypted()
	if err != nil {
		return o, err
	}
	o.Source, err = nativePrecopyGuestView(n.source, n.plan, true)
	if err != nil {
		return o, err
	}
	o.Destination, err = nativePrecopyGuestView(n.destination, n.plan, false)
	return o, err
}
func (n *nativePrecopySession) Migrate(c livePrecopyCall, final func() error) error {
	n.receivingMu.Lock()
	defer n.receivingMu.Unlock()
	if n.migrationAttempted {
		return fmt.Errorf("native migration already attempted; reconcile original dispatch")
	}
	n.migrationAttempted = true
	want, err := n.plan.call()
	if err != nil {
		return err
	}
	if final == nil || !reflect.DeepEqual(c, want) {
		return fmt.Errorf("native call differs from exact selected plan")
	}
	if !n.hostQualified {
		return fmt.Errorf("complete native host qualifier required")
	}
	if n.receiving == nil {
		return fmt.Errorf("original worker owned receiving image required")
	}
	d, err := n.source.Conn.LookupDomainByUUIDString(c.UUID)
	if err != nil {
		return err
	}
	defer d.Free()
	name, err := d.GetName()
	if err != nil || name != c.Name {
		return fmt.Errorf("native final source name differs")
	}
	uuid, err := d.GetUUIDString()
	if err != nil || uuid != c.UUID {
		return fmt.Errorf("native final source UUID differs")
	}
	// Resource metadata is refreshed inside the native primitive, immediately
	// before the final owner/fence/identity guard. Earlier snapshots cannot
	// bypass graph, network, capacity or occupied receiving-namespace refusal.
	ctx, cancel := context.WithDeadline(context.Background(), n.plan.ValidUntil)
	defer cancel()
	if _, err = n.checkResources(ctx); err != nil {
		return err
	}
	if err = n.checkHostProfile(ctx, true); err != nil {
		return err
	}
	params := nativePrecopyParameters(c)
	if err = final(); err != nil {
		return err
	}
	// Exactly ONE Migrate3, no retry/AbortJob/resume/undefine/power fallback.
	target, err := d.Migrate3(n.destination.Conn, params, nativePrecopyFlags)
	if err != nil {
		return err
	}
	if target == nil {
		return fmt.Errorf("native migration returned no destination handle")
	}
	return target.Free() // local resource release, never journal acceptance.
}
