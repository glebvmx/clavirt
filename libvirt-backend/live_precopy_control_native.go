//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

func nativeLiveSourceJob(ctx context.Context, vm domain.VmRecord, b store.LiveMigrationBinding, d store.LiveMigrationDispatch, p LivePrecopyProfile) (bool, error) {
	if _, err := liveControlBindings(vm, b, d, p); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	source, err := Open("qemu:///system")
	if err != nil {
		return false, err
	}
	defer source.Close()
	host, err := source.HostUUID()
	if err != nil || host != b.SourceHostUUID {
		return false, fmt.Errorf("original live source host differs")
	}
	guest, err := source.Conn.LookupDomainByUUIDString(b.LibvirtUUID)
	if err != nil {
		return false, err
	}
	defer guest.Free()
	name, err := guest.GetName()
	if err != nil || name != b.LibvirtName {
		return false, fmt.Errorf("original live source name differs")
	}
	active, err := guest.IsActive()
	if err != nil {
		return false, err
	}
	state, _, err := guest.GetState()
	if err != nil {
		return false, err
	}
	if !active && state == libvirt.DOMAIN_SHUTOFF {
		return false, nil
	}
	if !active || (state != libvirt.DOMAIN_RUNNING && state != libvirt.DOMAIN_PAUSED) {
		return false, fmt.Errorf("original source state unknown")
	}
	job, err := guest.GetJobInfo()
	if err != nil || job == nil {
		return false, fmt.Errorf("original source job unknown")
	}
	if job.Type == libvirt.DOMAIN_JOB_NONE {
		return false, nil
	}
	if job.Type != libvirt.DOMAIN_JOB_UNBOUNDED {
		return false, fmt.Errorf("source job outside bounded precopy control")
	}
	return true, ctx.Err()
}

type liveOutcomeNode struct {
	proof     store.LiveMigrationNodeProof
	activeXML string
}

func observeLiveOutcomeNode(backend *Backend, node executor.ColdMigrateNodeIdentity, b store.LiveMigrationBinding) (liveOutcomeNode, error) {
	var out liveOutcomeNode
	host, err := backend.HostUUID()
	if err != nil || host != node.HostUUID {
		return out, fmt.Errorf("live outcome host differs")
	}
	d, err := backend.Conn.LookupDomainByUUIDString(b.LibvirtUUID)
	if err != nil {
		return out, err
	}
	defer d.Free()
	uuid, err := d.GetUUIDString()
	if err != nil {
		return out, err
	}
	name, err := d.GetName()
	if err != nil || uuid != b.LibvirtUUID || name != b.LibvirtName {
		return out, fmt.Errorf("live outcome domain differs")
	}
	named, err := backend.Conn.LookupDomainByName(b.LibvirtName)
	if err != nil {
		return out, err
	}
	namedUUID, err := named.GetUUIDString()
	named.Free()
	if err != nil || namedUUID != uuid {
		return out, fmt.Errorf("live outcome name collision")
	}
	active, err := d.IsActive()
	if err != nil {
		return out, err
	}
	state, _, err := d.GetState()
	if err != nil {
		return out, err
	}
	running := state == libvirt.DOMAIN_RUNNING
	off := state == libvirt.DOMAIN_SHUTOFF
	if (running && !active) || (off && active) || (!running && !off) {
		return out, fmt.Errorf("live outcome domain not running or shutoff")
	}
	persistent, err := d.IsPersistent()
	if err != nil {
		return out, err
	}
	auto, once, err := readMigrationBootFlags(backend.Conn.GetLibVersion, d.GetAutostart, d.GetAutostartOnce)
	if err != nil {
		return out, err
	}
	managed, err := d.HasManagedSaveImage(0)
	if err != nil {
		return out, err
	}
	none, unqueryable, err := nativePrecopyJobView(active, off, d.GetJobInfo)
	if err != nil {
		return out, err
	}
	if running && !none {
		return out, fmt.Errorf("native live job still active")
	}
	xml, err := d.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
	if err != nil {
		return out, err
	}
	persistentHash := livePrecopyHash(xml)
	if running {
		xml, err = d.GetXMLDesc(libvirt.DOMAIN_XML_SECURE | libvirt.DOMAIN_XML_MIGRATABLE)
		if err != nil {
			return out, err
		}
		out.activeXML = xml
	}
	stateName := "shutoff"
	if running {
		stateName = "running"
	}
	out.proof = store.LiveMigrationNodeProof{NodeID: node.ID, HostUUID: host, UUID: uuid, Name: name, ObservedAt: time.Now().UTC(), State: stateName, Persistent: persistent, Autostart: auto, AutostartOnce: once, ManagedSave: managed, JobNone: none, InactiveJobUnqueryable: unqueryable, XMLSHA256: livePrecopyHash(xml), PersistentXMLSHA256: persistentHash}
	return out, nil
}
func nativeLiveOutcome(ctx context.Context, vm domain.VmRecord, b store.LiveMigrationBinding, d store.LiveMigrationDispatch, current LivePrecopyProfile) (store.LiveMigrationOutcomeProof, error) {
	var out store.LiveMigrationOutcomeProof
	in, err := liveControlBindings(vm, b, d, current)
	if err != nil {
		return out, err
	}
	source, err := Open("qemu:///system")
	if err != nil {
		return out, err
	}
	defer source.Close()
	if err = current.Nodes.Destination.CheckPKI(); err != nil {
		return out, err
	}
	destination, err := Open(current.Nodes.Destination.URI())
	if err != nil {
		return out, err
	}
	defer destination.Close()
	secure, err := destination.Conn.IsSecure()
	if err != nil || !secure {
		return out, fmt.Errorf("live outcome transport not secure")
	}
	encrypted, err := destination.Conn.IsEncrypted()
	if err != nil || !encrypted {
		return out, fmt.Errorf("live outcome transport not encrypted")
	}
	a, err := observeLiveOutcomeNode(source, current.Nodes.Source, b)
	if err != nil {
		return out, err
	}
	z, err := observeLiveOutcomeNode(destination, current.Nodes.Destination.ColdMigrateNodeIdentity, b)
	if err != nil {
		return out, err
	}
	sourceRunning := a.proof.State == "running"
	destRunning := z.proof.State == "running"
	if sourceRunning == destRunning {
		return out, fmt.Errorf("live outcome does not have one running guest")
	}
	af, err := livePrecopyHostProbe(ctx, current, false, sourceRunning, false)
	if err != nil {
		return out, err
	}
	zf, err := livePrecopyHostProbe(ctx, current, true, destRunning, false)
	if err != nil {
		return out, err
	}
	if af.EmulatorSHA256 != in.EmulatorSHA256 || zf.EmulatorSHA256 != in.EmulatorSHA256 || af.CASHA256 != zf.CASHA256 {
		return out, fmt.Errorf("live outcome host/data trust differs")
	}
	oracle := current
	oracle.GuestMarkerPath = in.HostProfile.GuestMarkerPath
	oracle.GuestMarkerSHA256 = in.HostProfile.GuestMarkerSHA256
	oracle.GuestAddress = in.HostProfile.GuestAddress
	oracle.GuestAlias = in.HostProfile.GuestAlias
	if err = livePrecopyGuestProbe(ctx, oracle, vm.Mac, destRunning); err != nil {
		return out, err
	}
	var shape string
	var capacity uint64
	flat := false
	if destRunning {
		var inv struct {
			Disks []struct{ Chain []struct{ Filename string } }
		}
		if json.Unmarshal(vm.ImportedInventory, &inv) != nil || len(inv.Disks) != 1 || len(inv.Disks[0].Chain) == 0 {
			return out, fmt.Errorf("original active disk binding missing")
		}
		projected := vm
		projected.NodeID = b.DestNode
		projected.Volumes = append([]domain.Volume(nil), vm.Volumes...)
		for i := range projected.Volumes {
			if projected.Volumes[i].Path == inv.Disks[0].Chain[0].Filename {
				projected.Volumes[i].Path = in.DestinationDisk
			}
		}
		abi, err := executor.InspectLiveMigrationSourceABI(z.activeXML, projected)
		if err != nil {
			return out, err
		}
		shape = abi.SourceShapeSHA256
		if shape != in.DestinationShapeSHA256 {
			return out, fmt.Errorf("destination migration ABI differs")
		}
		guest, err := destination.Conn.LookupDomainByUUIDString(b.LibvirtUUID)
		if err != nil {
			return out, err
		}
		info, err := guest.GetBlockInfo(in.DestinationDisk, 0)
		guest.Free()
		if err != nil {
			return out, err
		}
		capacity = info.Capacity
		// The receiving uploader registered a raw volume before writing qcow2
		// bytes. Refresh directory metadata before judging the final disk format.
		pool, err := destination.Conn.LookupStoragePoolByName(current.Nodes.Destination.StoragePool)
		if err != nil {
			return out, err
		}
		err = pool.Refresh(0)
		pool.Free()
		if err != nil {
			return out, err
		}
		volume, err := destination.Conn.LookupStorageVolByPath(in.DestinationDisk)
		if err != nil {
			return out, err
		}
		text, err := volume.GetXMLDesc(0)
		volume.Free()
		if err != nil {
			return out, err
		}
		flat, err = livePrecopyFlatVolume(text, in.DestinationDisk, capacity)
		if err != nil || !flat {
			return out, fmt.Errorf("destination full-copy layout unavailable")
		}
	}
	// Repeat native state after the independent host and guest reads. Timestamps
	// belong to this collector; unsupported inactive job APIs stay explicit.
	aa, err := observeLiveOutcomeNode(source, current.Nodes.Source, b)
	if err != nil {
		return out, err
	}
	zz, err := observeLiveOutcomeNode(destination, current.Nodes.Destination.ColdMigrateNodeIdentity, b)
	if err != nil {
		return out, err
	}
	if aa.proof.State != a.proof.State || zz.proof.State != z.proof.State || aa.proof.XMLSHA256 != a.proof.XMLSHA256 || zz.proof.XMLSHA256 != z.proof.XMLSHA256 || aa.proof.PersistentXMLSHA256 != a.proof.PersistentXMLSHA256 || zz.proof.PersistentXMLSHA256 != z.proof.PersistentXMLSHA256 {
		return out, fmt.Errorf("native live outcome changed during collection")
	}
	aa.proof.ProcessCount = len(af.Processes)
	aa.proof.EmulatorSHA256 = af.EmulatorSHA256
	zz.proof.ProcessCount = len(zf.Processes)
	zz.proof.EmulatorSHA256 = zf.EmulatorSHA256
	raw, _ := json.Marshal(b)
	out = store.LiveMigrationOutcomeProof{OperationID: d.OperationID, BindingSHA256: livePrecopyHash(string(raw)), InputsSHA256: d.Spec.InputsSHA256, Source: aa.proof, Destination: zz.proof, GuestVerified: true, GuestMarkerSHA256: oracle.GuestMarkerSHA256, DestinationDisk: in.DestinationDisk, DestinationShapeSHA256: shape, DestinationCapacity: capacity, DestinationFlat: flat}
	return out, ctx.Err()
}
