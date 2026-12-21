package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

type LiveMigrationNodeProof struct {
	NodeID, HostUUID, UUID, Name                      string
	ObservedAt                                        time.Time
	State                                             string
	Persistent, Autostart, AutostartOnce, ManagedSave bool
	JobNone, InactiveJobUnqueryable                   bool
	ProcessCount                                      int
	EmulatorSHA256, XMLSHA256, PersistentXMLSHA256    string
}
type LiveMigrationOutcomeProof struct {
	OperationID, BindingSHA256, InputsSHA256 string
	ActorStopped                             bool
	Source, Destination                      LiveMigrationNodeProof
	GuestVerified                            bool
	GuestMarkerSHA256                        string
	DestinationShapeSHA256                   string
	DestinationDisk                          string
	DestinationCapacity                      uint64
	DestinationFlat                          bool
}
type LiveMigrationResolution struct {
	OperationID, BindingSHA256, InputsSHA256, Outcome string
	SourceVM, ResultVM                                domain.VmRecord
	ResolvedAt                                        time.Time
}

var liveReceivingPath = regexp.MustCompile(`^clavirt-live-[0-9a-f]{64}\.qcow2$`)

func (s *Store) LiveMigrationResolution(id string, b LiveMigrationBinding) (LiveMigrationResolution, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.liveMigrationResolutionLocked(id, b)
}
func (s *Store) liveMigrationResolutionLocked(id string, b LiveMigrationBinding) (LiveMigrationResolution, bool, error) {
	var r LiveMigrationResolution
	found, err := s.liveAuditReadLocked(id, LiveMigrationResolutionEvent, &r)
	if err != nil || !found {
		return r, found, err
	}
	d, err := s.liveMigrationDispatchLocked(id, b)
	if err != nil {
		return r, false, err
	}
	op, err := s.checkLiveMigrationBindingLocked(id, b)
	if err != nil {
		return r, false, err
	}
	if r.OperationID != id || r.BindingSHA256 != liveBindingHash(b) || r.InputsSHA256 != d.Spec.InputsSHA256 || r.SourceVM.NodeID != b.SourceNode || r.SourceVM.Version != b.ExpectedVersion || r.ResultVM.Version != b.ExpectedVersion+1 || r.ResolvedAt.Before(d.ReservedAt) || r.ResolvedAt.After(time.Now()) {
		return r, false, sgError(domain.CodeUnknownState, "live resolution receipt differs")
	}
	if (r.Outcome == "destination_committed" && (op.Status != domain.OpSucceeded || op.Stage != "live_migration_committed" || r.ResultVM.NodeID != b.DestNode)) || (r.Outcome != "destination_committed" && (r.Outcome != "cancelled_source_retained" && r.Outcome != "failed_source_retained" || op.Status != domain.OpResolved || op.Stage != "live_migration_source_retained" || r.ResultVM.NodeID != b.SourceNode)) {
		return r, false, sgError(domain.CodeUnknownState, "live terminal state differs")
	}
	if r.SourceVM.VmID != b.VmID || r.SourceVM.Name != b.Name || r.SourceVM.LibvirtUUID != b.LibvirtUUID || r.SourceVM.LibvirtName != b.LibvirtName || !r.SourceVM.DataProtected || r.SourceVM.State != domain.VmActive {
		return r, false, sgError(domain.CodeUnknownState, "live source resolution snapshot differs")
	}
	want := r.SourceVM
	if r.Outcome == "destination_committed" {
		var in struct {
			DestinationShapeSHA256 string `json:"destination_shape_sha256"`
			DestinationDisk        string `json:"destination_disk"`
		}
		var inv struct {
			XMLSHA string `json:"xml_sha256"`
		}
		if json.Unmarshal(d.Spec.NativeInputs, &in) != nil || json.Unmarshal(r.ResultVM.ImportedInventory, &inv) != nil || !migrationSHA(inv.XMLSHA, 32) {
			return r, false, sgError(domain.CodeUnknownState, "live resolution inventory differs")
		}
		want, err = buildLiveMigrationDestination(r.SourceVM, b, in.DestinationDisk, inv.XMLSHA)
		if err != nil {
			return r, false, err
		}
	}
	want.Version = b.ExpectedVersion + 1
	if !reflect.DeepEqual(want, r.ResultVM) {
		return r, false, sgError(domain.CodeUnknownState, "live resolution protected fields differ")
	}
	return r, true, nil
}

// Only trusted native collection supplies this proof, never HTTP data or the
// diagnostic classifier. Client return/timeout/AbortJob acknowledgement is not
// proof. All metadata must postdate stopped local workers; offline native job
// queries remain explicitly unqueryable and need independent process absence.
func (s *Store) ResolveLiveMigration(id string, b LiveMigrationBinding, p LiveMigrationOutcomeProof) (LiveMigrationResolution, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out LiveMigrationResolution
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return out, err
	}
	defer s.db.Exec(`ROLLBACK`)
	if _, err := s.checkLiveMigrationBindingLocked(id, b); err != nil {
		return out, err
	}
	old, found, err := s.liveMigrationResolutionLocked(id, b)
	if err != nil || found {
		return old, err
	}
	_, counts, err := s.checkLiveControlLocked(id, b)
	if err != nil {
		return out, err
	}
	d, err := s.liveMigrationDispatchLocked(id, b)
	if err != nil {
		return out, err
	}
	exit, found, err := s.liveMigrationWorkerExitLocked(id, b)
	if err != nil || !found {
		return out, sgError(domain.CodeUnknownState, "live migration worker is not known stopped")
	}
	if !p.ActorStopped || p.OperationID != id || p.BindingSHA256 != liveBindingHash(b) || p.InputsSHA256 != d.Spec.InputsSHA256 || !p.GuestVerified || !migrationSHA(p.GuestMarkerSHA256, 32) {
		return out, sgError(domain.CodeUnknownState, "live outcome collection incomplete")
	}
	notBefore := exit.RecordedAt
	if counts[LiveMigrationAbortDispatchEvent] != 0 {
		if counts[LiveMigrationAbortExitEvent] != 1 {
			return out, sgError(domain.CodeUnknownState, "live abort worker still unresolved")
		}
		var abort liveMigrationAbortExit
		if _, err = s.liveAuditReadLocked(id, LiveMigrationAbortExitEvent, &abort); err != nil {
			return out, err
		}
		if abort.RecordedAt.After(notBefore) {
			notBefore = abort.RecordedAt
		}
	}
	var in struct {
		Schema                    int    `json:"schema"`
		VmID                      string `json:"vm_id"`
		Version                   int    `json:"version"`
		DestinationShapeSHA256    string `json:"destination_shape_sha256"`
		DestinationDisk           string `json:"destination_disk"`
		EmulatorSHA256            string `json:"emulator_sha256"`
		SourcePersistentXMLSHA256 string `json:"source_persistent_xml_sha256"`
		HostProfile               struct {
			GuestMarkerSHA256 string `json:"guest_marker_sha256"`
			Nodes             struct {
				Destination struct {
					StorageRoot string `json:"storage_root"`
				} `json:"destination"`
			} `json:"nodes"`
		} `json:"host_profile"`
	}
	if json.Unmarshal(d.Spec.NativeInputs, &in) != nil || in.Schema != 1 || in.VmID != b.VmID || in.Version != b.ExpectedVersion || !migrationSHA(in.EmulatorSHA256, 32) || !migrationSHA(in.SourcePersistentXMLSHA256, 32) || in.HostProfile.GuestMarkerSHA256 != p.GuestMarkerSHA256 {
		return out, sgError(domain.CodeUnknownState, "sealed native outcome profile missing or changed")
	}
	now := time.Now()
	valid := func(o LiveMigrationNodeProof, node, host string) bool {
		if o.NodeID != node || o.HostUUID != host || o.UUID != b.LibvirtUUID || o.Name != b.LibvirtName || !o.Persistent || o.Autostart || o.AutostartOnce || o.ManagedSave || o.ObservedAt.Before(notBefore) || o.ObservedAt.After(now) || now.Sub(o.ObservedAt) > 30*time.Second || !migrationSHA(o.XMLSHA256, 32) || !migrationSHA(o.PersistentXMLSHA256, 32) {
			return false
		}
		if o.State == "running" {
			return o.JobNone && !o.InactiveJobUnqueryable && o.ProcessCount == 1 && o.EmulatorSHA256 == in.EmulatorSHA256
		}
		return o.State == "shutoff" && !o.JobNone && o.InactiveJobUnqueryable && o.ProcessCount == 0
	}
	if !valid(p.Source, b.SourceNode, b.SourceHostUUID) || !valid(p.Destination, b.DestNode, b.DestHostUUID) || p.Source.PersistentXMLSHA256 != in.SourcePersistentXMLSHA256 {
		return out, sgError(domain.CodeUnknownState, "live source/peer state, job or process proof unavailable")
	}
	sourceRunning := p.Source.State == "running"
	destinationRunning := p.Destination.State == "running"
	if sourceRunning == destinationRunning {
		return out, sgError(domain.CodeUnknownState, "live outcome requires one running guest")
	}
	source, err := scanVM(s.db.QueryRow(`SELECT vm_id,name,state,data_protected,ip,active_generation_id,version,quarantine_started_at,reserved_name,reserved_ip,payload FROM vms WHERE vm_id=?`, b.VmID))
	if err != nil {
		return out, err
	}
	raw, _ := json.Marshal(source)
	var next domain.VmRecord
	if err = json.Unmarshal(raw, &next); err != nil {
		return out, err
	}
	outcome := "failed_source_retained"
	status := domain.OpResolved
	stage := "live_migration_source_retained"
	if sourceRunning {
		if counts[LiveMigrationCancelRequestEvent] == 1 {
			outcome = "cancelled_source_retained"
		}
	} else {
		if counts[LiveMigrationWorkerStartEvent] != 1 || p.DestinationShapeSHA256 != in.DestinationShapeSHA256 || !migrationSHA(in.DestinationShapeSHA256, 32) || p.DestinationDisk != in.DestinationDisk || !p.DestinationFlat || p.DestinationCapacity != 20<<30 || !filepath.IsAbs(in.HostProfile.Nodes.Destination.StorageRoot) || filepath.Dir(in.DestinationDisk) != in.HostProfile.Nodes.Destination.StorageRoot || !liveReceivingPath.MatchString(filepath.Base(in.DestinationDisk)) {
			return out, sgError(domain.CodeUnknownState, "live destination disk ownership/layout incomplete")
		}
		next, err = buildLiveMigrationDestination(source, b, in.DestinationDisk, p.Destination.PersistentXMLSHA256)
		if err != nil {
			return out, err
		}
		outcome = "destination_committed"
		status = domain.OpSucceeded
		stage = "live_migration_committed"
	}
	next.Version = b.ExpectedVersion + 1
	payload, err := payloadJSON(next)
	if err != nil {
		return out, err
	}
	// Dedicated guarded UPDATE: ordinary putVMTx deliberately refuses a live
	// fence. Only this exact original owner/version can clear it atomically.
	res, err := s.db.Exec(`UPDATE vms SET payload=?,version=?,fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=? AND version=? AND data_protected=1 AND state=?`, payload, next.Version, b.VmID, id, b.ExpectedVersion, string(domain.VmActive))
	if err != nil {
		return out, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return out, sgError(domain.CodeOCC, "live fence changed at resolution")
	}
	timestamp := time.Now().UTC()
	if _, err = s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=?,error_code=NULL,error_message=NULL WHERE operation_id=?`, status, stage, float64(timestamp.UnixNano())/1e9, id); err != nil {
		return out, err
	}
	out = LiveMigrationResolution{id, liveBindingHash(b), d.Spec.InputsSHA256, outcome, source, next, timestamp}
	if err = s.appendLiveAuditLocked(id, LiveMigrationResolutionEvent, out); err != nil {
		return LiveMigrationResolution{}, err
	}
	if err = s.commitLiveMigrationLocked(); err != nil {
		return LiveMigrationResolution{}, err
	}
	return out, nil
}

// Full non-shared copy becomes one flat active disk. The original source graph
// and all its provenance remain in the existing retained inventories. No disk,
// base, restore point or source definition is deleted by the ownership commit.
func buildLiveMigrationDestination(source domain.VmRecord, b LiveMigrationBinding, disk, xmlSHA string) (domain.VmRecord, error) {
	var inv map[string]json.RawMessage
	if json.Unmarshal(source.ImportedInventory, &inv) != nil || inv == nil {
		return source, fmt.Errorf("original live inventory unavailable")
	}
	var disks []struct {
		Target, Device, Bus string
		ReadOnly            bool `json:"read_only"`
		Chain               []struct {
			Filename, Format string
			VirtualSize      int64 `json:"virtual_size_bytes"`
		}
	}
	if json.Unmarshal(inv["disks"], &disks) != nil || len(disks) != 1 || disks[0].Target != "vda" || disks[0].Device != "disk" || disks[0].Bus != "virtio" || disks[0].ReadOnly || len(disks[0].Chain) == 0 || disks[0].Chain[0].VirtualSize != 20<<30 {
		return source, fmt.Errorf("original live disk inventory differs")
	}
	paths := map[string]bool{}
	for _, image := range disks[0].Chain {
		if image.Format != "qcow2" || image.Filename == "" || paths[image.Filename] {
			return source, fmt.Errorf("original live graph differs")
		}
		paths[image.Filename] = true
	}
	var files []struct{ Path, Role string }
	if json.Unmarshal(inv["files"], &files) != nil {
		return source, fmt.Errorf("original live files missing")
	}
	emulator := ""
	for _, f := range files {
		if f.Role == "host_emulator" {
			if emulator != "" {
				return source, fmt.Errorf("ambiguous live emulator")
			}
			emulator = f.Path
		} else if !paths[f.Path] {
			return source, fmt.Errorf("unknown retained live resource")
		}
	}
	if emulator == "" {
		return source, fmt.Errorf("live emulator missing")
	}
	var active []domain.Volume
	topFound, emuFound := false, false
	for _, v := range source.Volumes {
		if v.Path == emulator {
			if emuFound {
				return source, fmt.Errorf("duplicate emulator volume")
			}
			emuFound = true
			active = append(active, v)
			continue
		}
		if !paths[v.Path] || !v.DataProtected {
			return source, fmt.Errorf("unprotected or unknown live resource")
		}
		if v.Path == disks[0].Chain[0].Filename {
			if topFound {
				return source, fmt.Errorf("duplicate live top")
			}
			topFound = true
			v.Path = disk
			active = append(active, v)
		}
	}
	for path := range paths {
		protected := false
		for _, v := range source.Volumes {
			if v.Path == path && v.DataProtected {
				protected = true
			}
		}
		if !protected {
			return source, fmt.Errorf("retained live dependency lacks protected volume")
		}
	}
	if !topFound || !emuFound {
		return source, fmt.Errorf("live active resource mapping missing")
	}
	next := source
	next.NodeID = b.DestNode
	next.Volumes = active
	set := func(k string, v any) { inv[k], _ = json.Marshal(v) }
	set("node_id", b.DestNode)
	set("observed_state", "running")
	set("metadata_origin", "live_migration_native_verified_no_remote_stat")
	set("xml_sha256", xmlSHA)
	set("fingerprint", "")
	set("existing_version", b.ExpectedVersion+1)
	set("files", []map[string]any{{"path": emulator, "role": "host_emulator", "protection": "external_protected", "identity": "", "modified_ns": 0, "size_bytes": 0}, {"path": disk, "role": "disk", "protection": "external_protected", "identity": "", "modified_ns": 0, "size_bytes": 0}})
	set("disks", []map[string]any{{"target": "vda", "bus": "virtio", "device": "disk", "read_only": false, "chain": []map[string]any{{"filename": disk, "format": "qcow2", "virtual_size_bytes": int64(20 << 30)}}}})
	next.ImportedInventory, _ = json.Marshal(inv)
	next.RetainedImportInventories = append(append([]json.RawMessage(nil), source.RetainedImportInventories...), append(json.RawMessage(nil), source.ImportedInventory...))
	// Keep every unrelated VM field, including identity, DATA, lifecycle, IP and
	// generations; only the active location/graph and retained source are changed.
	want := source
	want.NodeID = next.NodeID
	want.Volumes = next.Volumes
	want.ImportedInventory = next.ImportedInventory
	want.RetainedImportInventories = next.RetainedImportInventories
	if !reflect.DeepEqual(want, next) {
		return source, fmt.Errorf("live builder changed protected VM fields")
	}
	return next, nil
}
