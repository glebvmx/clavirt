//go:build linux

package libvirtbackend

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/executor"
)

// Only hashes/config/identity are sealed in the original dispatch. Raw secure
// XML stays in private worker memory and must be fetched/verified again there.
type livePrecopyInputs struct {
	HostProfile               *LivePrecopyProfile            `json:"host_profile,omitempty"`
	DestinationShapeSHA256    string                         `json:"destination_shape_sha256,omitempty"`
	SourcePersistentXMLSHA256 string                         `json:"source_persistent_xml_sha256,omitempty"`
	EmulatorSHA256            string                         `json:"emulator_sha256,omitempty"`
	Schema                    int                            `json:"schema"`
	Nodes                     executor.ColdMigrateNodeConfig `json:"nodes"`
	VmID                      string                         `json:"vm_id"`
	Version                   int                            `json:"version"`
	SourceXMLSHA256           string                         `json:"source_xml_sha256"`
	DestinationXMLSHA256      string                         `json:"destination_xml_sha256"`
	DestinationDisk           string                         `json:"destination_disk"`
	RetainedDestinationSHA256 string                         `json:"retained_destination_sha256"`
	MigrationPort             int                            `json:"migration_port"`
	DisksPort                 int                            `json:"disks_port"`
	ObservedAt                time.Time                      `json:"observed_at"`
	ValidUntil                time.Time                      `json:"valid_until"`
}

func (p livePrecopyPlan) sealedInputs() ([]byte, error) {
	if _, err := p.call(); err != nil {
		return nil, err
	}
	return json.Marshal(livePrecopyInputs{HostProfile: p.HostProfile, DestinationShapeSHA256: p.DestinationShapeSHA256, SourcePersistentXMLSHA256: p.SourcePersistentXMLSHA256, EmulatorSHA256: p.EmulatorSHA256, Schema: 1, Nodes: p.Nodes, VmID: p.VM.VmID, Version: p.VM.Version, SourceXMLSHA256: p.SourceXMLSHA256, DestinationXMLSHA256: p.DestinationXMLSHA256, DestinationDisk: p.DestinationDisk, RetainedDestinationSHA256: p.RetainedDestinationSHA256, MigrationPort: p.MigrationPort, DisksPort: p.DisksPort, ObservedAt: p.ObservedAt, ValidUntil: p.ValidUntil})
}

// The caller's guard must check the committed worker-start witness, current VM
// fence and inherited single-writer FD. Input equivalence alone grants nothing.
func (p livePrecopyPlan) checkReceivingBinding(r LiveMigrationWorkerRequest) error {
	want, err := p.sealedInputs()
	if err != nil {
		return err
	}
	if err = r.Binding.Validate(); err != nil {
		return err
	}
	if err = r.Dispatch.Spec.Validate(); err != nil {
		return err
	}
	b := r.Binding
	d := r.Dispatch
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if d.OperationID == "" || d.BindingSHA256 != livePrecopyHash(string(raw)) || string(want) != string(d.Spec.NativeInputs) || d.Spec.InputsSHA256 != livePrecopyHash(string(want)) || d.ReservedAt.IsZero() || !d.Deadline.Equal(d.ReservedAt.Add(time.Duration(d.Spec.TimeoutSeconds)*time.Second)) || !time.Now().Before(d.Deadline) || d.ReservedAt.After(time.Now()) {
		return fmt.Errorf("receiving disk differs from original dispatch")
	}
	if b.VmID != p.VM.VmID || b.Name != p.VM.Name || b.LibvirtName != p.VM.LibvirtName || b.LibvirtUUID != p.VM.LibvirtUUID || b.ExpectedVersion != p.VM.Version || b.SourceNode != p.Nodes.Source.ID || b.SourceHostUUID != p.Nodes.Source.HostUUID || b.DestNode != p.Nodes.Destination.ID || b.DestHostUUID != p.Nodes.Destination.HostUUID || p.Nodes.Source.ID != p.VM.NodeID {
		return fmt.Errorf("receiving disk original VM or route differs")
	}
	return nil
}

func decodeLivePrecopyInputs(raw []byte) (livePrecopyInputs, error) {
	return decodeLivePrecopyInputsMode(raw, true)
}
func decodeLivePrecopyInputsMode(raw []byte, fresh bool) (livePrecopyInputs, error) {
	var in livePrecopyInputs
	if len(raw) > 64<<10 || json.Unmarshal(raw, &in) != nil {
		return in, fmt.Errorf("bounded native live inputs required")
	}
	encoded, err := json.Marshal(in)
	if err != nil || string(encoded) != string(raw) || in.Schema != 1 || in.HostProfile == nil || in.HostProfile.Validate() != nil || in.VmID == "" || in.Version < 1 {
		return in, fmt.Errorf("canonical qualified native live inputs required")
	}
	if in.HostProfile.Nodes != in.Nodes || in.MigrationPort != in.HostProfile.MigrationPort || in.DisksPort != in.HostProfile.DisksPort {
		return in, fmt.Errorf("native live inputs/config differ")
	}
	for _, hash := range []string{in.SourceXMLSHA256, in.DestinationXMLSHA256, in.RetainedDestinationSHA256, in.SourcePersistentXMLSHA256, in.EmulatorSHA256, in.DestinationShapeSHA256} {
		if !livePrecopyDigest(hash) {
			return in, fmt.Errorf("native live inputs/artifacts differ")
		}
	}
	now := time.Now()
	if in.ObservedAt.IsZero() || in.ObservedAt.After(now) || (fresh && (now.Sub(in.ObservedAt) > 30*time.Second || !in.ValidUntil.After(now))) || in.ValidUntil.After(in.ObservedAt.Add(30*time.Second)) {
		return in, fmt.Errorf("native live input qualification expired")
	}
	return in, nil
}
