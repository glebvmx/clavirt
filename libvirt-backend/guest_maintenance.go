package libvirtbackend

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/executor"
)

//go:embed guest_maintenance.py
var guestMaintenanceScript string

type GuestKeyFile struct {
	Path         string `json:"path"`
	Kind         string `json:"kind"`
	Action       string `json:"action"`
	UID          uint32 `json:"uid"`
	GID          uint32 `json:"gid"`
	Mode         uint32 `json:"mode"`
	Bytes        int64  `json:"bytes,omitempty"`
	Matches      int    `json:"matches"`
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
}

// All paths and public keys are private server configuration, never HTTP fields.
type GuestMaintenanceProfile struct {
	Source          LocalBackupSource   `json:"source"`
	UUID            string              `json:"uuid"`
	Name            string              `json:"name"`
	ExpectedVersion int                 `json:"expected_version"`
	XMLSHA256       string              `json:"xml_sha256"`
	Seed            SeedRotationProfile `json:"seed"`
	OldKey          string              `json:"old_key"`
	NewKey          string              `json:"new_key"`
	AccessKey       string              `json:"access_key,omitempty"`
	Files           []GuestKeyFile      `json:"files"`
}

var guestAuthPath = regexp.MustCompile(`^/(root|home/[a-z_][a-z0-9_-]{0,31})/\.ssh/authorized_keys$`)
var guestCachePath = regexp.MustCompile(`^/var/lib/cloud/(instances/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}/(user-data\.txt|cloud-config\.txt)|seed/nocloud(-net)?/user-data)$`)
var guestPicklePath = regexp.MustCompile(`^/var/lib/cloud/instances/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}/obj\.pkl$`)

func (p GuestMaintenanceProfile) Validate() error {
	id, err := executor.ParseAllowHostMutateUUID(p.UUID)
	// Validate the seed's immutable post-rotation identity using its accepted schema.
	if err != nil || id != p.UUID || p.Source.Validate() != nil || p.Seed.Validate() != nil || p.Seed.UUID != p.UUID || p.Seed.Name != p.Name || p.Seed.Source != p.Source || p.Seed.XMLSHA256 != p.XMLSHA256 || p.ExpectedVersion < 1 || p.Seed.OldKey != p.OldKey || p.Seed.NewKey != p.NewKey || len(p.Files) < 1 || len(p.Files) > 8 {
		return fmt.Errorf("invalid isolated guest maintenance binding")
	}
	seen := map[string]bool{}
	auth := 0
	if p.AccessKey != "" && (!publicEd25519(p.AccessKey) || len(p.AccessKey) > 512 || strings.Fields(p.AccessKey)[1] == strings.Fields(p.OldKey)[1] || strings.Fields(p.AccessKey)[1] == strings.Fields(p.NewKey)[1]) {
		return fmt.Errorf("invalid additional access key")
	}
	appends := 0
	for _, f := range p.Files {
		pickle := f.Kind == "cloud_init_pickle"
		if filepath.Clean(f.Path) != f.Path || seen[f.Path] || !copyHash.MatchString(f.BeforeSHA256) || !copyHash.MatchString(f.AfterSHA256) || (!pickle && f.Mode != 0600 && f.Mode != 0644) || pickle && (f.Mode != 0400 || f.Bytes < 1 || f.Bytes > 1<<20) || !pickle && f.Bytes != 0 {
			return fmt.Errorf("invalid guest file pins")
		}
		seen[f.Path] = true
		if f.Kind == "authorized_keys" && guestAuthPath.MatchString(f.Path) {
			auth++
		} else if pickle && guestPicklePath.MatchString(f.Path) {
			// One exact cloud-init cache, never a general binary editor.
		} else if f.Kind != "cloud_init_cache" || !guestCachePath.MatchString(f.Path) {
			return fmt.Errorf("guest path outside maintenance scope")
		}
		switch f.Action {
		case "append_access":
			if p.AccessKey == "" || len(p.Files) != 1 || f.Path != "/home/ansible/.ssh/authorized_keys" || f.Kind != "authorized_keys" || f.UID != 1000 || f.GID != 1000 || f.Mode != 0600 || f.Matches != 0 || f.BeforeSHA256 == f.AfterSHA256 {
				return fmt.Errorf("additional access requires one pinned ansible key file")
			}
			appends++
		case "verify":
			if f.Matches != 0 || f.BeforeSHA256 != f.AfterSHA256 {
				return fmt.Errorf("invalid guest verification pins")
			}
		case "replace", "remove":
			if pickle || f.Matches < 1 || f.Matches > 8 || f.BeforeSHA256 == f.AfterSHA256 || f.Kind == "cloud_init_cache" && f.Action != "replace" {
				return fmt.Errorf("invalid guest transformation")
			}
		case "replace_fixed_width":
			if !pickle || f.Matches < 1 || f.Matches > 8 || f.BeforeSHA256 == f.AfterSHA256 {
				return fmt.Errorf("invalid bounded pickle transformation")
			}
		default:
			return fmt.Errorf("invalid guest action")
		}
	}
	if auth == 0 {
		return fmt.Errorf("replacement login key verification required")
	}
	if (p.AccessKey != "") != (appends == 1) {
		return fmt.Errorf("additional access key must have exactly one append")
	}
	return nil
}

func (p GuestMaintenanceProfile) Binding() executor.GuestMaintenanceBinding {
	raw, _ := json.Marshal(p)
	return executor.GuestMaintenanceBinding{ProfileSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), VMID: p.UUID, UUID: p.UUID, Name: p.Name, NodeID: p.Source.ID, HostUUID: p.Source.HostUUID, ExpectedVersion: p.ExpectedVersion, XMLSHA256: p.XMLSHA256}
}

type guestMaintenance struct {
	profile  GuestMaintenanceProfile
	physical func() error
	execute  func(context.Context, []byte, func() error) ([]byte, error)
}

func NewGuestMaintenance(p GuestMaintenanceProfile, physical func() error, execute func(context.Context, []byte, func() error) ([]byte, error)) (executor.ConfiguredGuestMaintenance, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if physical == nil || execute == nil {
		return nil, fmt.Errorf("guest physical guard and fixed transport required")
	}
	// Own the slice; caller mutation cannot change a sealed provider's plan.
	p.Files = append([]GuestKeyFile(nil), p.Files...)
	return &guestMaintenance{p, physical, execute}, nil
}
func (g *guestMaintenance) Binding() executor.GuestMaintenanceBinding { return g.profile.Binding() }
func (g *guestMaintenance) run(ctx context.Context, mode string, claim func() error) (map[string]any, error) {
	guard := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := claim(); e != nil {
			return e
		}
		if e := g.physical(); e != nil {
			return e
		}
		data, st, e := g.profile.Seed.read()
		if e != nil {
			return e
		}
		if st.Ino != g.profile.Seed.Inode || seedHash(data) != g.profile.Seed.AfterSHA256 || strings.Contains(string(data), strings.Fields(g.profile.OldKey)[1]) {
			return fmt.Errorf("cleaned seed identity or key drift")
		}
		return nil
	}
	if e := guard(); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(map[string]any{"mode": mode, "profile": g.profile})
	if e != nil || len(raw) > 64<<10 {
		return nil, fmt.Errorf("guest request exceeds limit")
	}
	reply, e := g.execute(ctx, raw, guard)
	if e != nil {
		return nil, e
	}
	var r struct {
		Schema           int    `json:"schema"`
		Mode             string `json:"mode"`
		Files            int    `json:"files"`
		Verified         bool   `json:"verified"`
		ExecutionGranted bool   `json:"execution_granted"`
	}
	if json.Unmarshal(reply, &r) != nil || r.Schema != 1 || r.Mode != mode || r.Files != len(g.profile.Files) || r.Verified != (mode != "preview") || r.ExecutionGranted {
		return nil, fmt.Errorf("guest proof differs")
	}
	if e = guard(); e != nil {
		return nil, e
	}
	return map[string]any{"profile_sha256": g.Binding().ProfileSHA256, "vm_id": g.profile.UUID, "expected_version": g.profile.ExpectedVersion, "configured_files": r.Files, "configured_guest_files_verified": r.Verified, "execution_granted": false, "network_access_verified": false}, nil
}
func (g *guestMaintenance) Preview(ctx context.Context) (map[string]any, error) {
	return g.run(ctx, "preview", func() error { return nil })
}
func (g *guestMaintenance) Run(ctx context.Context, _ string, _ bool, claim func() error) error {
	if _, e := g.run(ctx, "apply", claim); e != nil {
		return e
	}
	_, e := g.run(ctx, "verify", claim)
	return e
}

func (p GuestMaintenanceProfile) checkGuestXML(inactive, live string) error {
	if err := p.Seed.checkXML(inactive); err != nil {
		return err
	}
	var a, z copyGuest
	if xml.Unmarshal([]byte(inactive), &a) != nil || xml.Unmarshal([]byte(live), &z) != nil || z.UUID != p.UUID || z.Name != p.Name || !reflect.DeepEqual(a.NICs, z.NICs) || !reflect.DeepEqual(a.Disks, z.Disks) {
		return fmt.Errorf("guest live mapping differs from pinned disconnected XML")
	}
	if len(a.Disks) != 2 {
		return fmt.Errorf("guest copy disk set differs")
	}
	disk := filepath.Join(p.Source.Root, "copy-"+p.UUID+"-disk.qcow2")
	for _, v := range a.Disks {
		if v.Source.File == disk && v.Type == "file" && v.Device == "disk" && v.Driver.Type == "qcow2" && v.Readonly == nil {
			return nil
		}
	}
	return fmt.Errorf("guest writable disk is not the prepared copy")
}
