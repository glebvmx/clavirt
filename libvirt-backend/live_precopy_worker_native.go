//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"

	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

func nativeLiveMigrationCallbacks() (liveMigrationNative, func(LiveMigrationWorkerRequest) error) {
	return runNativeLiveWorker, admitNativeLiveWorker
}
func admitNativeLiveWorker(r LiveMigrationWorkerRequest) error {
	var profile LivePrecopyProfile
	if r.Abort != nil {
		if json.Unmarshal(r.Abort.Profile, &profile) != nil || profile.Validate() != nil {
			return fmt.Errorf("live native abort profile unqualified")
		}
		raw, _ := json.Marshal(profile)
		if string(raw) != string(r.Abort.Profile) || livePrecopyHash(string(raw)) != r.Abort.ProfileSHA256 {
			return fmt.Errorf("live native abort profile unqualified")
		}
	} else {
		in, err := decodeLivePrecopyInputs(r.Dispatch.Spec.NativeInputs)
		if err != nil {
			return fmt.Errorf("live native worker profile unqualified")
		}
		profile = *in.HostProfile
		raw, _ := json.Marshal(profile)
		if string(raw) != string(r.Binding.Profile) {
			return fmt.Errorf("live original profile differs")
		}
	}
	if profile.UUID != r.Binding.LibvirtUUID || profile.Nodes.Source.HostUUID != r.Binding.SourceHostUUID || profile.Nodes.Source.ID != r.Binding.SourceNode || profile.Nodes.Destination.HostUUID != r.Binding.DestHostUUID || profile.Nodes.Destination.ID != r.Binding.DestNode {
		return fmt.Errorf("live native worker route unqualified")
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer f.Close()
	hash, err := sgLinkExecutableHash(f)
	if err != nil || hash != profile.WorkerSHA256 {
		return fmt.Errorf("live native worker ELF unqualified")
	}
	return nil
}
func runNativeLiveWorker(r LiveMigrationWorkerRequest, guard func() error) error {
	if guard == nil {
		return fmt.Errorf("original live worker guard missing")
	}
	if err := guard(); err != nil {
		return err
	}
	s, err := store.Open(r.Journal)
	if err != nil {
		return err
	}
	defer s.Close()
	vm, err := s.GetVM(r.Binding.VmID)
	if err != nil {
		return err
	}
	if r.Abort != nil {
		var profile LivePrecopyProfile
		if json.Unmarshal(r.Abort.Profile, &profile) != nil {
			return fmt.Errorf("abort profile invalid")
		}
		if _, err = liveControlBindings(vm, r.Binding, r.Dispatch, profile); err != nil {
			return err
		}
		ctx, cancel := context.WithDeadline(context.Background(), r.Abort.Deadline)
		defer cancel()
		active, err := nativeLiveSourceJob(ctx, vm, r.Binding, r.Dispatch, profile)
		if err != nil {
			return err
		}
		if !active {
			return nil
		}
		source, err := Open("qemu:///system")
		if err != nil {
			return err
		}
		defer source.Close()
		host, err := source.HostUUID()
		if err != nil || host != r.Binding.SourceHostUUID {
			return fmt.Errorf("abort source host changed")
		}
		guest, err := source.Conn.LookupDomainByUUIDString(r.Binding.LibvirtUUID)
		if err != nil {
			return err
		}
		defer guest.Free()
		name, err := guest.GetName()
		if err != nil || name != r.Binding.LibvirtName {
			return fmt.Errorf("abort source domain changed")
		}
		job, err := guest.GetJobInfo()
		if err != nil || job == nil {
			return fmt.Errorf("abort source job unknown")
		}
		if job.Type == libvirt.DOMAIN_JOB_NONE {
			return nil
		}
		if job.Type != libvirt.DOMAIN_JOB_UNBOUNDED {
			return fmt.Errorf("abort source job outside original precopy")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = guard(); err != nil {
			return err
		}
		return guest.AbortJob() // Exactly one request; never resume, retry or resolve.
	}
	in, err := decodeLivePrecopyInputs(r.Dispatch.Spec.NativeInputs)
	if err != nil {
		return err
	}
	if _, err = liveControlBindings(vm, r.Binding, r.Dispatch, *in.HostProfile); err != nil {
		return err
	}
	source, err := Open("qemu:///system")
	if err != nil {
		return err
	}
	host, err := source.HostUUID()
	if err != nil || host != r.Binding.SourceHostUUID {
		source.Close()
		return fmt.Errorf("live source changed")
	}
	d, err := source.Conn.LookupDomainByUUIDString(r.Binding.LibvirtUUID)
	if err != nil {
		source.Close()
		return err
	}
	text, err := d.GetXMLDesc(libvirt.DOMAIN_XML_SECURE | libvirt.DOMAIN_XML_MIGRATABLE)
	d.Free()
	source.Close()
	if err != nil || livePrecopyHash(text) != in.SourceXMLSHA256 {
		return fmt.Errorf("live source secure snapshot changed")
	}
	p := livePrecopyPlan{HostProfile: in.HostProfile, Nodes: in.Nodes, VM: vm, SourceXML: text, SourceXMLSHA256: in.SourceXMLSHA256, SourcePersistentXMLSHA256: in.SourcePersistentXMLSHA256, EmulatorSHA256: in.EmulatorSHA256, DestinationShapeSHA256: in.DestinationShapeSHA256, DestinationXMLSHA256: in.DestinationXMLSHA256, DestinationDisk: in.DestinationDisk, RetainedDestinationSHA256: in.RetainedDestinationSHA256, MigrationPort: in.MigrationPort, DisksPort: in.DisksPort, ObservedAt: in.ObservedAt, ValidUntil: in.ValidUntil}
	if err = p.checkReceivingBinding(r); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(context.Background(), r.Dispatch.Deadline)
	defer cancel()
	qualify := func(ctx context.Context, p livePrecopyPlan, session livePrecopySession) error {
		n, ok := session.(*nativePrecopySession)
		if !ok || !reflect.DeepEqual(n.plan, p) {
			return fmt.Errorf("native live session differs")
		}
		if err := n.checkHostProfile(ctx, true); err != nil {
			return err
		}
		if err := livePrecopyGuestProbe(ctx, *p.HostProfile, vm.Mac, false); err != nil {
			return err
		}
		if err := n.createReceiving(ctx, r, guard); err != nil {
			return err
		}
		n.hostQualified = true
		return nil
	}
	return runLivePrecopyNative(ctx, p, guard, qualify, openNativePrecopy)
}
