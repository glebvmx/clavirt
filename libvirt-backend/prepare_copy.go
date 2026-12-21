package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

// Private operator configuration, never an HTTP request body. DomainXML has a
// NEW identity/custom CPU and references the two retained offline input files.
type CopyProfile struct {
	Source    LocalBackupSource `json:"target"`
	DomainXML string            `json:"domain_xml"`
	Files     []CopyInput       `json:"files"`
}
type CopyInput struct {
	OwnerUID     uint32 `json:"owner_uid"`
	Path         string `json:"path"`
	Format       string `json:"format"`
	Bytes        int64  `json:"bytes"`
	VirtualBytes int64  `json:"virtual_bytes"`
	SHA256       string `json:"sha256"`
}
type copyGuest struct {
	Name   string `xml:"name"`
	UUID   string `xml:"uuid"`
	Memory struct {
		Unit  string `xml:"unit,attr"`
		Value uint64 `xml:",chardata"`
	} `xml:"memory"`
	VCPU uint64 `xml:"vcpu"`
	NICs []struct {
		Type string `xml:"type,attr"`
		MAC  struct {
			Address string `xml:"address,attr"`
		} `xml:"mac"`
		Source struct {
			Network string `xml:"network,attr"`
		} `xml:"source"`
		Link struct {
			State string `xml:"state,attr"`
		} `xml:"link"`
	} `xml:"devices>interface"`
	Disks []struct {
		Type   string `xml:"type,attr"`
		Device string `xml:"device,attr"`
		Driver struct {
			Type string `xml:"type,attr"`
		} `xml:"driver"`
		Source struct {
			File string `xml:"file,attr"`
		} `xml:"source"`
		Readonly *struct{} `xml:"readonly"`
	} `xml:"devices>disk"`
}

var copyHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
var copyOp = regexp.MustCompile(`^op-copy-[0-9]+$`)

func (p CopyProfile) Validate() error {
	if p.Source.Validate() != nil || len(p.DomainXML) == 0 || len(p.DomainXML) > 128<<10 || len(p.Files) != 2 {
		return fmt.Errorf("invalid configured copy profile")
	}
	var g copyGuest
	if xml.Unmarshal([]byte(p.DomainXML), &g) != nil || !backupLocalName.MatchString(g.Name) || g.Name == executor.DemoName {
		return fmt.Errorf("invalid copy domain")
	}
	u, err := executor.ParseAllowHostMutateUUID(g.UUID)
	if err != nil || u != g.UUID || u == executor.DemoLibvirtUUID || u == executor.ReservedALibvirtUUID || u == executor.ReservedCLibvirtUUID || u == executor.ReservedBLibvirtUUID || u == "00000000-0000-0000-0000-000000000000" {
		return fmt.Errorf("copy requires new UUID")
	}
	if g.Memory.Unit != "KiB" || g.Memory.Value == 0 || g.Memory.Value%1024 != 0 || g.Memory.Value > 64<<20 || g.VCPU == 0 || g.VCPU > 64 || len(g.NICs) != 1 || g.NICs[0].Type != "network" || g.NICs[0].Link.State != "down" || g.NICs[0].Source.Network == "" || len(g.Disks) != 2 {
		return fmt.Errorf("copy requires bounded RAM/CPU, one disconnected managed NIC and two files")
	}
	for i, f := range p.Files {
		if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path || f.Bytes <= 0 || f.Bytes > 8<<30 || f.VirtualBytes <= 0 || f.VirtualBytes > 1<<40 || !copyHash.MatchString(f.SHA256) {
			return fmt.Errorf("invalid pinned copy input")
		}
		if i == 0 && f.VirtualBytes%(1<<30) != 0 || i == 1 && f.VirtualBytes != f.Bytes {
			return fmt.Errorf("invalid pinned copy virtual size")
		}
		d := g.Disks[i]
		if d.Type != "file" || d.Source.File != f.Path || d.Driver.Type != f.Format {
			return fmt.Errorf("copy disk mapping differs")
		}
		if i == 0 && (f.Format != "qcow2" || d.Device != "disk" || d.Readonly != nil) || i == 1 && (f.Format != "raw" || d.Device != "cdrom" || d.Readonly == nil || f.Path == p.Files[0].Path) {
			return fmt.Errorf("copy supports standalone qcow2 and readonly raw CDROM")
		}
	}
	if strings.Contains(p.DomainXML, "urn:clavirt:") {
		return fmt.Errorf("copy template contains another operation marker")
	}
	return nil
}
func (p CopyProfile) Binding() store.CopyBinding {
	var g copyGuest
	_ = xml.Unmarshal([]byte(p.DomainXML), &g)
	raw, _ := json.Marshal(p)
	vm := domain.VmRecord{VmID: g.UUID, LibvirtUUID: g.UUID, LibvirtName: g.Name, Name: g.Name, ReservedName: g.Name, NodeID: p.Source.ID, State: domain.VmStopped, Version: 1, DataProtected: true, Mac: g.NICs[0].MAC.Address, NetworkName: g.NICs[0].Source.Network, MemoryMB: int(g.Memory.Value / 1024), VCPUs: int(g.VCPU)}
	vm.DiskGB = int(p.Files[0].VirtualBytes / (1 << 30))
	vm.Generations = []domain.Generation{}
	for i, suffix := range []string{"disk.qcow2", "cidata.iso"} {
		vm.Volumes = append(vm.Volumes, domain.Volume{VolumeID: fmt.Sprintf("copy-%d", i), OwnerVmID: vm.VmID, Kind: "external", DataProtected: true, Path: filepath.Join(p.Source.Root, "copy-"+g.UUID+"-"+suffix)})
	}
	return store.CopyBinding{ProfileSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), HostUUID: p.Source.HostUUID, VM: vm}
}
func (p CopyProfile) definition(op string) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	if !copyOp.MatchString(op) {
		return "", fmt.Errorf("invalid copy operation")
	}
	b := p.Binding()
	paths := map[string]string{}
	for i, f := range p.Files {
		paths[f.Path] = b.VM.Volumes[i].Path
	}
	text, err := executor.RestoreTargetDefinitionXML(p.DomainXML, paths, op, b.ProfileSHA256, b.ProfileSHA256)
	if err != nil {
		return "", err
	}
	return copyDefinitionLayout(text)
}

type configuredCopyProvider struct {
	profile CopyProfile
	worker  ColdMigrationWorkerConfig
}

func NewConfiguredCopy(p CopyProfile, w ColdMigrationWorkerConfig) (executor.ConfiguredCopy, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := w.Validate(); err != nil {
		return nil, err
	}
	p.Files = append([]CopyInput(nil), p.Files...)
	return &configuredCopyProvider{p, w}, nil
}
func (p *configuredCopyProvider) Binding() store.CopyBinding { return p.profile.Binding() }
func (p *configuredCopyProvider) call(ctx context.Context, method, op string) (importvm.Preview, error) {
	n := coldWorkerNode{config: p.worker}
	r, err := n.call(ctx, coldWorkerRequest{Method: method, CopyProfile: &p.profile, Namespace: op}, nil, true)
	if err != nil {
		return importvm.Preview{}, err
	}
	if r.CopyInventory == nil {
		return importvm.Preview{}, fmt.Errorf("copy proof missing")
	}
	return *r.CopyInventory, nil
}
func (p *configuredCopyProvider) Preview(ctx context.Context) error {
	_, err := p.call(ctx, "copy-preview", "")
	return err
}
func (p *configuredCopyProvider) Prepare(ctx context.Context, op string) (importvm.Preview, error) {
	return p.call(ctx, "copy-prepare", op)
}
func (p *configuredCopyProvider) Verify(ctx context.Context, op string) (importvm.Preview, error) {
	return p.call(ctx, "copy-verify", op)
}

func (p *configuredCopyProvider) RecoverDefinition(ctx context.Context, op string) (importvm.Preview, error) {
	return p.call(ctx, "copy-recover-definition", op)
}

type copyNativeRunner func(CopyProfile, string, string) (importvm.Preview, error)

func serveCopyWorker(r coldWorkerRequest, out io.Writer, run copyNativeRunner) error {
	clean := coldWorkerRequest{Version: r.Version, Method: r.Method, CopyProfile: r.CopyProfile, Namespace: r.Namespace}
	if !reflect.DeepEqual(clean, r) || r.CopyProfile == nil || run == nil {
		return fmt.Errorf("mixed copy worker scope")
	}
	if r.Method != "copy-preview" && r.Method != "copy-prepare" && r.Method != "copy-verify" && r.Method != "copy-recover-definition" {
		return fmt.Errorf("unsupported copy method")
	}
	if r.Method == "copy-preview" && r.Namespace != "" || r.Method != "copy-preview" && !copyOp.MatchString(r.Namespace) {
		return fmt.Errorf("copy worker operation mismatch")
	}
	if err := r.CopyProfile.Validate(); err != nil {
		return err
	}
	p, err := run(*r.CopyProfile, r.Method, r.Namespace)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, CopyInventory: &p})
}
