//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"libvirt.org/go/libvirt"
)

func (n *nativePrecopySession) checkHostProfile(ctx context.Context, freePorts bool) error {
	p := n.plan
	if p.HostProfile == nil || p.HostProfile.UUID != p.VM.LibvirtUUID || !reflect.DeepEqual(p.HostProfile.Nodes, p.Nodes) || !livePrecopyDigest(p.SourcePersistentXMLSHA256) || !livePrecopyDigest(p.EmulatorSHA256) {
		return fmt.Errorf("complete native host profile unavailable")
	}
	source, err := livePrecopyHostProbe(ctx, *p.HostProfile, false, true, false)
	if err != nil {
		return err
	}
	peer, err := livePrecopyHostProbe(ctx, *p.HostProfile, true, false, freePorts)
	if err != nil {
		return err
	}
	if source.EmulatorSHA256 != p.EmulatorSHA256 || peer.EmulatorSHA256 != p.EmulatorSHA256 || source.CASHA256 != peer.CASHA256 {
		return fmt.Errorf("native emulator or data TLS trust differs")
	}
	return p.fresh()
}
func prepareNativeLivePrecopy(ctx context.Context, vm domain.VmRecord, profile LivePrecopyProfile) (out executor.LiveMigrationPreparation, refusal error) {
	phase := "profile"
	// Only fixed phase labels go to stderr; upstream errors and secure XML stay
	// private. This diagnoses a refused gate without exporting credential payloads.
	defer func() {
		if refusal != nil {
			fmt.Fprintf(os.Stderr, "live_prepare_refusal phase=%s\n", phase)
		}
	}()
	if err := profile.Validate(); err != nil {
		return out, err
	}
	if vm.LibvirtUUID != profile.UUID {
		return out, fmt.Errorf("live UUID differs from configured profile")
	}
	p := livePrecopyPlan{Nodes: profile.Nodes, VM: vm, HostProfile: &profile, ObservedAt: time.Now().UTC(), MigrationPort: profile.MigrationPort, DisksPort: profile.DisksPort}
	p.ValidUntil = p.ObservedAt.Add(30 * time.Second)
	phase = "source-connection"
	source, err := Open("qemu:///system")
	if err != nil {
		return out, err
	}
	defer source.Close()
	id, err := source.HostUUID()
	if err != nil || id != p.Nodes.Source.HostUUID {
		return out, fmt.Errorf("native live source host differs")
	}
	d, err := source.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return out, err
	}
	defer d.Free()
	phase = "source-secure-metadata"
	p.SourceXML, err = d.GetXMLDesc(libvirt.DOMAIN_XML_SECURE | libvirt.DOMAIN_XML_MIGRATABLE)
	if err != nil {
		return out, fmt.Errorf("live source secure metadata unavailable")
	}
	p.SourceXMLSHA256 = livePrecopyHash(p.SourceXML)
	phase = "source-persistent-abi"
	persistent, err := d.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	if err != nil {
		return out, err
	}
	p.SourcePersistentXMLSHA256, err = livePrecopyPersistentSourceHash(persistent, p.SourceXML, vm)
	if err != nil {
		return out, err
	}
	phase = "destination-abi"
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	p.DestinationDisk = p.Nodes.Destination.StorageRoot + "/clavirt-live-" + hex.EncodeToString(nonce[:]) + ".qcow2"
	destinationXML, err := executor.BuildLiveMigrationDestinationXML(p.SourceXML, vm, p.Nodes.Destination.StorageRoot, p.DestinationDisk)
	if err != nil {
		return out, err
	}
	p.DestinationXMLSHA256 = livePrecopyHash(destinationXML)
	projected := vm
	projected.Volumes = append([]domain.Volume(nil), vm.Volumes...)
	sourceABI, err := executor.InspectLiveMigrationSourceABI(p.SourceXML, vm)
	if err != nil {
		return out, err
	}
	for i := range projected.Volumes {
		if projected.Volumes[i].Path == sourceABI.DiskPath {
			projected.Volumes[i].Path = p.DestinationDisk
		}
	}
	destinationABI, err := executor.InspectLiveMigrationSourceABI(destinationXML, projected)
	if err != nil {
		return out, err
	}
	p.DestinationShapeSHA256 = destinationABI.SourceShapeSHA256
	phase = "destination-rpc"
	if err = p.Nodes.Destination.CheckPKI(); err != nil {
		return out, err
	}
	destination, err := Open(p.Nodes.Destination.URI())
	if err != nil {
		return out, err
	}
	defer destination.Close()
	phase = "retained-destination"
	retained, err := destination.Conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return out, err
	}
	defer retained.Free()
	retainedXML, err := retained.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	if err != nil {
		return out, err
	}
	p.RetainedDestinationSHA256 = livePrecopyHash(retainedXML)
	// The independent process observation supplies the currently running source
	// emulator identity; it must equal both hosts' installed emulator bytes.
	phase = "source-host"
	facts, err := livePrecopyHostProbe(ctx, profile, false, true, false)
	if err != nil {
		return out, err
	}
	p.EmulatorSHA256 = facts.EmulatorSHA256
	n := &nativePrecopySession{plan: p, source: source, destination: destination}
	phase = "guest-oracle"
	if err = livePrecopyGuestProbe(ctx, profile, vm.Mac, false); err != nil {
		return out, err
	}
	phase = "both-hosts"
	if err = n.checkHostProfile(ctx, true); err != nil {
		return out, err
	}
	phase = "resources"
	if _, err = n.checkResources(ctx); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	phase = "sealed-inputs"
	raw, err := p.sealedInputs()
	if err != nil {
		return out, err
	}
	root, _ := json.Marshal(profile)
	out = executor.LiveMigrationPreparation{Profile: root, NativeInputs: raw, ObservedAt: p.ObservedAt, ValidUntil: p.ValidUntil, TimeoutSeconds: 300}
	return out, nil
}
