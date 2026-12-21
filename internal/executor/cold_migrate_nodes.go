package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Two explicit compute identities, with a local source and a TLS libvirt peer.
// Neither URLs nor certificate paths come from a staff migration request.
type ColdMigrateNodeIdentity struct {
	ID       string `json:"id"`
	HostUUID string `json:"host_uuid"`
}

type ColdMigrateDestination struct {
	ColdMigrateNodeIdentity
	Endpoint    string `json:"endpoint"`
	PKIPath     string `json:"pki_path"`
	StoragePool string `json:"storage_pool"`
	StorageRoot string `json:"storage_root"`
}

type ColdMigrateNodeConfig struct {
	Version     int                     `json:"version"`
	Source      ColdMigrateNodeIdentity `json:"source"`
	Destination ColdMigrateDestination  `json:"destination"`
}

var migrationNodeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func (c ColdMigrateNodeConfig) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("migration nodes version must be 1")
	}
	for _, n := range []ColdMigrateNodeIdentity{c.Source, c.Destination.ColdMigrateNodeIdentity} {
		id, err := ParseAllowHostMutateUUID(n.HostUUID)
		if !migrationNodeID.MatchString(n.ID) || err != nil || id != n.HostUUID || id == "00000000-0000-0000-0000-000000000000" {
			return fmt.Errorf("migration node requires a stable ID and canonical nonzero host UUID")
		}
	}
	if c.Source.ID == c.Destination.ID || c.Source.HostUUID == c.Destination.HostUUID {
		return fmt.Errorf("migration source and destination must be different hosts")
	}
	return c.Destination.Validate()
}

func (d ColdMigrateDestination) Validate() error {
	id, err := ParseAllowHostMutateUUID(d.HostUUID)
	if !migrationNodeID.MatchString(d.ID) || err != nil || id != d.HostUUID || id == "00000000-0000-0000-0000-000000000000" {
		return fmt.Errorf("migration destination identity invalid")
	}
	u, err := url.Parse(d.Endpoint)
	if err != nil || u.Scheme != "qemu+tls" || u.Hostname() == "" || u.User != nil || u.Path != "/system" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("migration endpoint must be qemu+tls://host[:port]/system without userinfo or parameters")
	}
	for _, p := range []string{d.PKIPath, d.StorageRoot} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fmt.Errorf("migration PKI and storage roots must be clean absolute directories")
		}
	}
	if !migrationNodeID.MatchString(d.StoragePool) {
		return fmt.Errorf("migration storage pool required")
	}
	return nil
}

func LoadColdMigrateNodeConfig(path string) (ColdMigrateNodeConfig, error) {
	var c ColdMigrateNodeConfig
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return c, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return c, err
	}
	if !st.Mode().IsRegular() || st.Size() > 64*1024 || st.Mode().Perm()&0022 != 0 || !migrationTrustedOwner(st) {
		return c, fmt.Errorf("migration config must be a regular file <=64KiB, not writable by group/others")
	}
	dec := json.NewDecoder(io.LimitReader(f, 64*1024+1))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return c, fmt.Errorf("migration config must contain exactly one JSON object")
	}
	return c, c.Validate()
}

func migrationTrustedOwner(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && (s.Uid == 0 || int(s.Uid) == os.Geteuid())
}

// TLS verification and certificate sanity checks cannot be disabled by config.
func (d ColdMigrateDestination) URI() string {
	u, _ := url.Parse(d.Endpoint) // callers must validate the enclosing config first
	u.RawQuery = url.Values{"pkipath": {d.PKIPath}, "no_verify": {"0"}, "no_sanity": {"0"}}.Encode()
	return u.String()
}

// Explicit credentials prevent libvirt's optional-client-certificate behavior
// or a fallback to the operator's system/user PKI. Parents must be admin trusted.
func (d ColdMigrateDestination) CheckPKI() error {
	st, err := os.Lstat(d.PKIPath)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || !migrationTrustedOwner(st) {
		return fmt.Errorf("migration PKI directory must exist and not be writable by group/others")
	}
	if err := fssecure.RequireOwnerOnly(filepath.Join(d.PKIPath, "clientkey.pem")); err != nil {
		return fmt.Errorf("migration client key must be owner-only: %w", err)
	}
	for _, name := range []string{"cacert.pem", "clientcert.pem"} {
		st, err := os.Lstat(filepath.Join(d.PKIPath, name))
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Mode().Perm()&0022 != 0 || !migrationTrustedOwner(st) {
			return fmt.Errorf("migration %s must be a nonempty regular file, not writable by group/others", name)
		}
	}
	return nil
}

func migrationOwnershipError(message string) error {
	return &policy.Error{Code: domain.CodeOwnership, Message: message}
}

func (c ColdMigrateNodeConfig) ValidateRoute(vm domain.VmRecord, source, dest string) error {
	if vm.NodeID != c.Source.ID || (source != "" && source != vm.NodeID) || dest != c.Destination.ID {
		return migrationOwnershipError("migration route does not match configured nodes and current VM ownership")
	}
	return nil
}

// The pool namespace is deterministic and cannot escape via a caller's VM ID.
func ColdMigrateObjectPrefix(vmID string) string {
	h := sha256.Sum256([]byte(vmID))
	return "clavirt-" + hex.EncodeToString(h[:12]) + "-"
}

type ColdMigrateDestinationObservation struct {
	HostUUID          string
	AvailableBytes    uint64
	IdentityCollision bool
}

type ColdMigrateDestinationObserver func(ColdMigrateDestination, domain.VmRecord, []ColdMigrateNetworkFact, string) (ColdMigrateDestinationObservation, error)

// NewColdMigrateNodeProbe composes read-only source discovery with facts obtained
// from the authenticated peer. No Copy, Define or Start surface is exposed here.
func NewColdMigrateNodeProbe(c ColdMigrateNodeConfig, src *importvm.Source, hostUUID func() (string, error), bootGuard func(string) error, dest ColdMigrateDestinationObserver, networkReaders ...ColdMigrateNetworkReader) (ColdMigrateProbe, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if src == nil || src.NodeID != c.Source.ID || hostUUID == nil || bootGuard == nil || dest == nil {
		return nil, fmt.Errorf("migration node observers unavailable or misbound")
	}
	var networkReader ColdMigrateNetworkReader
	if len(networkReaders) > 1 {
		return nil, fmt.Errorf("ambiguous source network reader")
	}
	if len(networkReaders) == 1 {
		networkReader = networkReaders[0]
	}
	return func(vm domain.VmRecord, destNode string) (ColdMigrateHostSnapshot, error) {
		var snap ColdMigrateHostSnapshot
		if err := c.ValidateRoute(vm, "", destNode); err != nil {
			return snap, err
		}
		id, err := hostUUID()
		if err != nil {
			return snap, err
		}
		if id != c.Source.HostUUID {
			return snap, migrationOwnershipError("source libvirt host identity changed")
		}
		if err := bootGuard(vm.LibvirtUUID); err != nil {
			return snap, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		p, err := importvm.Discover(ctx, *src, vm.LibvirtUUID)
		if err != nil {
			return snap, err
		}
		snap.SourcePoweredOff = p.State == "shutoff"
		if !snap.SourcePoweredOff {
			return snap, nil
		}
		xml, err := src.XML(vm.LibvirtUUID)
		if err != nil {
			return snap, err
		}
		plan, err := ColdMigratePlanFromInventory(vm, p, xml)
		if err != nil {
			return snap, err
		}
		plan.Networks, err = CollectColdMigrateNetworks(plan.DomainXML, networkReader)
		if err != nil {
			return snap, err
		}
		peers, _, err := importvm.PeerResources(ctx, *src, vm.LibvirtUUID)
		if err != nil {
			return snap, err
		}
		if err = importvm.Conflicts(p.ResourceRefs(), peers); err != nil {
			return snap, &policy.Error{Code: domain.CodeConflict, Message: "migration source has conflicting peer resources"}
		}
		obs, err := dest(c.Destination, vm, plan.Networks, plan.DomainXML)
		if err != nil {
			return snap, &policy.Error{Code: domain.CodeUnknownState, Message: "migration destination unavailable", Details: map[string]any{"reason": "destination_unavailable"}}
		}
		if obs.HostUUID != c.Destination.HostUUID || obs.HostUUID == id {
			return snap, migrationOwnershipError("destination libvirt host identity mismatched")
		}
		snap.DestCapacityOK = obs.AvailableBytes >= uint64(plan.TransferBytes)
		snap.DestIdentityCollision = obs.IdentityCollision
		snap.Plan = &plan
		snap.SourceHostUUID, snap.DestHostUUID = id, obs.HostUUID
		return snap, nil
	}, nil
}

// Use the import discovery's actual image chain, including dependencies absent
// from inactive XML. Firmware/emulator files remain host prerequisites, not VM data.
func ColdMigratePlanFromInventory(vm domain.VmRecord, p importvm.Preview, xml string) (ColdMigratePlan, error) {
	var plan ColdMigratePlan
	h := sha256.Sum256([]byte(xml))
	if !p.Supported || p.NodeID != vm.NodeID || p.UUID != vm.LibvirtUUID || p.XMLSHA256 != hex.EncodeToString(h[:]) {
		return plan, migrationOwnershipError("migration source inventory unsupported, stale or misbound")
	}
	plan = ColdMigratePlan{Name: p.Name, UUID: p.UUID, DomainXML: xml, SourceFingerprint: p.Fingerprint}
	if err := BindPlanToVM(plan, vm); err != nil {
		return ColdMigratePlan{}, err
	}
	seen := map[string]bool{}
	basePaths := map[string]string{}
	for _, f := range p.Files {
		switch f.Role {
		case "firmware_loader", "firmware_template", "host_emulator":
			continue
		case "disk", "backing_dependency", "nvram":
		default:
			return ColdMigratePlan{}, fmt.Errorf("unsupported migration resource role")
		}
		if seen[f.Path] {
			continue
		}
		base := filepath.Base(f.Path)
		if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path || (basePaths[base] != "" && basePaths[base] != f.Path) || f.Size < 0 || plan.TransferBytes > math.MaxInt64-f.Size {
			return ColdMigratePlan{}, fmt.Errorf("migration inventory paths or byte count invalid")
		}
		seen[f.Path], basePaths[base] = true, f.Path
		plan.TransferBytes += f.Size
		plan.Files = append(plan.Files, ColdMigrateFile{SourceAbs: f.Path, DestRel: base, SizeBytes: f.Size, Role: f.Role})
		if f.Role == "nvram" {
			plan.NVRAMRel = base
		}
	}
	if len(plan.Files) == 0 || plan.TransferBytes <= 0 || strings.TrimSpace(plan.SourceFingerprint) == "" {
		return ColdMigratePlan{}, fmt.Errorf("migration inventory has no measurable resources")
	}
	return plan, nil
}
