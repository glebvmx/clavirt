package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

// Private typed invocation primitive. This is not an HTTP request, serialized
// proof or execution grant. The stage worker must supply a complete trusted
// native qualifier; execution has no implicit default profile.
type livePrecopyPlan struct {
	DestinationShapeSHA256                                                            string
	HostProfile                                                                       *LivePrecopyProfile
	SourcePersistentXMLSHA256                                                         string
	EmulatorSHA256                                                                    string
	Nodes                                                                             executor.ColdMigrateNodeConfig
	VM                                                                                domain.VmRecord
	SourceXML                                                                         string
	SourceXMLSHA256, DestinationXMLSHA256, DestinationDisk, RetainedDestinationSHA256 string
	MigrationPort, DisksPort                                                          int
	ObservedAt, ValidUntil                                                            time.Time
}
type livePrecopyCall struct {
	UUID, Name, DestinationXML, DestinationDisk, MigrationURI, ListenAddress, TLSDestination, DiskTarget string
	DisksPort                                                                                            int
}
type livePrecopyGuest struct {
	UUID, Name, XMLSHA256                                                                string
	Active, Running, Shutoff, Persistent, Autostart, AutostartOnce, ManagedSave, JobNone bool
	// Inactive libvirt11.3 domains do not support GetJobInfo. This is NOT
	// JOB_NONE or readiness: the mandatory qualifier must reconcile inactivity
	// against original single-writer intent and independent peer process facts.
	InactiveJobUnqueryable bool
	PersistentXMLSHA256    string
}
type livePrecopyObservation struct {
	SourceHostUUID, DestinationHostUUID string
	Secure, Encrypted                   bool
	Source, Destination                 livePrecopyGuest
}
type livePrecopySession interface {
	Observe() (livePrecopyObservation, error)
	Migrate(livePrecopyCall, func() error) error
	Close() error
}
type livePrecopyOpener func(livePrecopyPlan) (livePrecopySession, error)
type livePrecopyQualifier func(context.Context, livePrecopyPlan, livePrecopySession) error

func livePrecopyHash(text string) string {
	v := sha256.Sum256([]byte(text))
	return hex.EncodeToString(v[:])
}
func livePrecopyDigest(v string) bool {
	b, err := hex.DecodeString(v)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == v
}
func (p livePrecopyPlan) fresh() error {
	now := time.Now()
	if p.ObservedAt.IsZero() || p.ObservedAt.After(now) || now.Sub(p.ObservedAt) > 30*time.Second || !p.ValidUntil.After(now) || p.ValidUntil.After(p.ObservedAt.Add(30*time.Second)) {
		return fmt.Errorf("native pre-copy qualification expired or unbounded")
	}
	return nil
}
func (p livePrecopyPlan) call() (livePrecopyCall, error) {
	var c livePrecopyCall
	if err := p.Nodes.Validate(); err != nil {
		return c, err
	}
	if err := p.Nodes.ValidateRoute(p.VM, p.Nodes.Source.ID, p.Nodes.Destination.ID); err != nil {
		return c, err
	}
	if err := p.fresh(); err != nil {
		return c, err
	}
	if !livePrecopyDigest(p.SourceXMLSHA256) || livePrecopyHash(p.SourceXML) != p.SourceXMLSHA256 || !livePrecopyDigest(p.DestinationXMLSHA256) || !livePrecopyDigest(p.RetainedDestinationSHA256) {
		return c, fmt.Errorf("native pre-copy artifact pins invalid")
	}
	abi, err := executor.InspectLiveMigrationSourceABI(p.SourceXML, p.VM)
	if err != nil {
		return c, err
	}
	text, err := executor.BuildLiveMigrationDestinationXML(p.SourceXML, p.VM, p.Nodes.Destination.StorageRoot, p.DestinationDisk)
	if err != nil {
		return c, err
	}
	if livePrecopyHash(text) != p.DestinationXMLSHA256 {
		return c, fmt.Errorf("derived destination XML differs from sealed plan")
	}
	u, _ := url.Parse(p.Nodes.Destination.Endpoint)
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() || ip.String() != u.Hostname() || p.MigrationPort <= 1024 || p.MigrationPort > 65535 || p.DisksPort <= 1024 || p.DisksPort > 65535 || p.DisksPort == p.MigrationPort {
		return c, fmt.Errorf("native pre-copy requires exact private IPv4 and distinct bounded ports")
	}
	c = livePrecopyCall{UUID: p.VM.LibvirtUUID, Name: p.VM.LibvirtName, DestinationXML: text, DestinationDisk: p.DestinationDisk, MigrationURI: "tcp://" + net.JoinHostPort(ip.String(), strconv.Itoa(p.MigrationPort)), ListenAddress: ip.String(), TLSDestination: ip.String(), DiskTarget: abi.DiskTarget, DisksPort: p.DisksPort}
	return c, nil
}
func (p livePrecopyPlan) validateObservation(o livePrecopyObservation) error {
	if o.SourceHostUUID != p.Nodes.Source.HostUUID || o.DestinationHostUUID != p.Nodes.Destination.HostUUID || !o.Secure || !o.Encrypted {
		return fmt.Errorf("native pre-copy route or verified TLS differs")
	}
	for _, g := range []livePrecopyGuest{o.Source, o.Destination} {
		if g.UUID != p.VM.LibvirtUUID || g.Name != p.VM.LibvirtName || !g.Persistent || g.Autostart || g.AutostartOnce || g.ManagedSave {
			return fmt.Errorf("native pre-copy domain identity/boot/job metadata differs")
		}
	}
	if !o.Source.JobNone || o.Source.InactiveJobUnqueryable || o.Destination.JobNone || !o.Destination.InactiveJobUnqueryable {
		return fmt.Errorf("native job observation outside active-source/inactive-target profile")
	}
	if p.SourcePersistentXMLSHA256 != "" && o.Source.PersistentXMLSHA256 != p.SourcePersistentXMLSHA256 {
		return fmt.Errorf("native source persistent definition changed")
	}
	if !o.Source.Active || !o.Source.Running || o.Source.Shutoff || o.Source.XMLSHA256 != p.SourceXMLSHA256 || o.Destination.Active || o.Destination.Running || !o.Destination.Shutoff || o.Destination.XMLSHA256 != p.RetainedDestinationSHA256 {
		return fmt.Errorf("native pre-copy source or retained destination changed")
	}
	return nil
}

// Qualifier must independently prove current CPU/machine/backing/storage-owned
// receiving disk/capacity, memory+NBD TLS/AppArmor and network/retained-definition
// safety. Its absence refuses BEFORE connections or effects. Model qualifiers
// are only test callbacks, never native admission. The explicit server profile
// and original worker consume this primitive through the existing executor.
func runLivePrecopyNative(ctx context.Context, p livePrecopyPlan, guard func() error, qualify livePrecopyQualifier, open livePrecopyOpener) error {
	if guard == nil || qualify == nil || open == nil {
		return fmt.Errorf("complete native pre-copy qualifier/guard unavailable")
	}
	call, err := p.call()
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = guard(); err != nil {
		return err
	}
	node, err := open(p)
	if err != nil {
		return fmt.Errorf("native pre-copy connections unavailable")
	}
	defer node.Close()
	obs, err := node.Observe()
	if err != nil {
		return fmt.Errorf("native pre-copy metadata unavailable")
	}
	if err = p.validateObservation(obs); err != nil {
		return err
	}
	if err = qualify(ctx, p, node); err != nil {
		return fmt.Errorf("complete native pre-copy profile refused")
	}
	final := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		obs, err := node.Observe()
		if err != nil {
			return fmt.Errorf("native pre-copy final metadata unavailable")
		}
		if err = p.validateObservation(obs); err != nil {
			return err
		}
		if err = p.fresh(); err != nil {
			return err
		}
		return guard()
	}
	// Session must invoke final immediately before its one Migrate3. Neither a
	// nil result nor error/timeout is journal success, cancellation or owner commit.
	if err = node.Migrate(call, final); err != nil {
		return fmt.Errorf("native pre-copy RPC ended; reconcile original attempt, no retry")
	}
	return nil
}

// INACTIVE XML includes libvirt-added non-migratable defaults (USB controllers,
// disabled audio, PS/2 keyboard). It is retained, never sent to Migrate3. Bind its
// exact bytes and existing cold file references to the strictly inspected active
// migratable ABI instead of applying that different XML syntax contract to it.
func livePrecopyPersistentSourceHash(persistent, migratable string, vm domain.VmRecord) (string, error) {
	abi, err := executor.InspectLiveMigrationSourceABI(migratable, vm)
	if err != nil {
		return "", err
	}
	retained, err := executor.DiscoverColdMigratePlan(persistent)
	if err != nil || retained.UUID != vm.LibvirtUUID || retained.Name != vm.LibvirtName || retained.NVRAMRel != "" || len(retained.Files) != 1 || retained.Files[0].SourceAbs != abi.DiskPath {
		return "", fmt.Errorf("persistent source identity/file profile differs")
	}
	return livePrecopyHash(persistent), nil
}
