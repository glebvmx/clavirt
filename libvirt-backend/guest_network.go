package libvirtbackend

import (
	"context"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"regexp"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

//go:embed guest_network.py
var guestNetworkScript string

type GuestNetworkFilePin struct {
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
	XattrsSHA256 string `json:"xattrs_sha256"`
	Bytes        int64  `json:"bytes"`
	UID          uint32 `json:"uid"`
	GID          uint32 `json:"gid"`
	Mode         uint32 `json:"mode"`
}
type GuestNetworkSeedPin struct {
	Bytes  int64  `json:"bytes"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	SHA256 string `json:"sha256"`
}
type GuestNetworkProfile struct {
	StaticAssignment *securitygroup.IPGrant `json:"static_assignment,omitempty"`
	Source           LocalBackupSource      `json:"source"`
	UUID             string                 `json:"uuid"`
	Name             string                 `json:"name"`
	ExpectedVersion  int                    `json:"expected_version"`
	XMLSHA256        string                 `json:"xml_sha256"`
	MAC              string                 `json:"mac"`
	Network          string                 `json:"network"`
	NetworkSHA256    string                 `json:"network_sha256"`
	Seed             GuestNetworkSeedPin    `json:"seed"`
	Netplan          GuestNetworkFilePin    `json:"netplan"`
	AuthorizedKeys   GuestNetworkFilePin    `json:"authorized_keys"`
}

func guestNetworkPostimage(mac string) []byte {
	return []byte(fmt.Sprintf("network:\n  version: 2\n  ethernets:\n    id0:\n      match:\n        macaddress: \"%s\"\n      dhcp4: true\n      dhcp6: false\n      accept-ra: false\n      link-local: []\n      dhcp-identifier: mac\n      optional: true\n", mac))
}
func (p GuestNetworkProfile) Validate() error {
	id, e := executor.ParseAllowHostMutateUUID(p.UUID)
	mac, me := net.ParseMAC(p.MAC)
	if e != nil || id != p.UUID || p.Source.Validate() != nil || p.Name == "" || p.ExpectedVersion < 1 || !copyHash.MatchString(p.XMLSHA256) || me != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != p.MAC || !copyNetworkName.MatchString(p.Network) || !copyHash.MatchString(p.NetworkSHA256) {
		return fmt.Errorf("invalid isolated guest network binding")
	}
	post, err := p.postimage()
	if err != nil {
		return err
	}
	s, f, a := p.Seed, p.Netplan, p.AuthorizedKeys
	if s.Bytes < 32768 || s.Bytes > 4<<20 || s.Device == 0 || s.Inode == 0 || !copyHash.MatchString(s.SHA256) {
		return fmt.Errorf("invalid guest network seed pin")
	}
	if f.UID != 0 || f.GID != 0 || f.Mode != 0600 || f.Bytes < 1 || f.Bytes > 4096 || !copyHash.MatchString(f.BeforeSHA256) || !copyHash.MatchString(f.XattrsSHA256) || f.BeforeSHA256 == f.AfterSHA256 || f.AfterSHA256 != seedHash(post) {
		return fmt.Errorf("invalid fixed netplan transformation")
	}
	if a.UID != 1000 || a.GID != 1000 || a.Mode != 0600 || a.Bytes < 1 || a.Bytes > 16384 || !copyHash.MatchString(a.BeforeSHA256) || a.AfterSHA256 != a.BeforeSHA256 || a.XattrsSHA256 != "" {
		return fmt.Errorf("invalid readonly ansible key pin")
	}
	return nil
}
func (p GuestNetworkProfile) Binding() executor.GuestNetworkBinding {
	raw, _ := json.Marshal(p)
	var assignment *securitygroup.IPGrant
	if p.StaticAssignment != nil {
		owned := *p.StaticAssignment
		assignment = &owned
	}
	return executor.GuestNetworkBinding{StaticAssignment: assignment, ProfileSHA256: seedHash(raw), VMID: p.UUID, UUID: p.UUID, Name: p.Name, NodeID: p.Source.ID, HostUUID: p.Source.HostUUID, ExpectedVersion: p.ExpectedVersion, XMLSHA256: p.XMLSHA256}
}
func (p GuestNetworkProfile) checkXML(inactive, live string) error {
	var a, z copyGuest
	if seedHash([]byte(inactive)) != p.XMLSHA256 || xml.Unmarshal([]byte(inactive), &a) != nil || xml.Unmarshal([]byte(live), &z) != nil || a.UUID != p.UUID || a.Name != p.Name || z.UUID != p.UUID || z.Name != p.Name || len(a.NICs) != 1 || !reflect.DeepEqual(a.NICs, z.NICs) || !reflect.DeepEqual(a.Disks, z.Disks) || len(a.Disks) != 2 {
		return fmt.Errorf("guest network copy definition/mapping differs")
	}
	nic := a.NICs[0]
	if nic.Type != "network" || nic.MAC.Address != p.MAC || nic.Source.Network != p.Network || nic.Link.State != "down" {
		return fmt.Errorf("guest network copy must have exact disconnected NIC")
	}
	disk, seed := false, false
	for _, d := range a.Disks {
		if d.Type != "file" {
			return fmt.Errorf("guest network disk type differs")
		}
		switch d.Source.File {
		case filepath.Join(p.Source.Root, "copy-"+p.UUID+"-disk.qcow2"):
			disk = d.Device == "disk" && d.Driver.Type == "qcow2" && d.Readonly == nil
		case filepath.Join(p.Source.Root, "copy-"+p.UUID+"-cidata.iso"):
			seed = d.Device == "cdrom" && d.Driver.Type == "raw" && d.Readonly != nil
		default:
			return fmt.Errorf("guest network has foreign disk")
		}
	}
	if !disk || !seed {
		return fmt.Errorf("guest network copy disk binding differs")
	}
	return nil
}
func (p GuestNetworkProfile) checkNetwork(raw string) error {
	hash, e := executor.ColdMigrateNetworkFingerprint("network", p.Network, raw)
	var n struct {
		Forward []struct{} `xml:"forward"`
	}
	if e != nil || hash != p.NetworkSHA256 || xml.Unmarshal([]byte(raw), &n) != nil || len(n.Forward) != 0 {
		return fmt.Errorf("guest network must be pinned isolated network")
	}
	return p.checkStaticNetwork(raw)
}
func (p GuestNetworkProfile) checkSeed() error {
	// Reuse only the established pinned readonly ISO reader, not its key writer.
	s := SeedRotationProfile{Source: p.Source, Path: filepath.Join(p.Source.Root, "copy-"+p.UUID+"-cidata.iso"), Bytes: p.Seed.Bytes, Device: p.Seed.Device, UID: p.Seed.UID, GID: p.Seed.GID}
	data, st, e := s.read()
	if e != nil {
		return e
	}
	if st.Ino != p.Seed.Inode || seedHash(data) != p.Seed.SHA256 {
		return fmt.Errorf("guest network seed drift")
	}
	return nil
}

type configuredGuestNetwork struct {
	profile  GuestNetworkProfile
	physical func() error
	execute  func(context.Context, []byte, func() error) ([]byte, error)
}

func NewConfiguredGuestNetwork(p GuestNetworkProfile, physical func() error, execute func(context.Context, []byte, func() error) ([]byte, error)) (executor.ConfiguredGuestNetwork, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if physical == nil || execute == nil {
		return nil, fmt.Errorf("guest network physical guard/fixed transport required")
	}
	if p.StaticAssignment != nil {
		owned := *p.StaticAssignment
		p.StaticAssignment = &owned
	}
	return &configuredGuestNetwork{p, physical, execute}, nil
}
func (g *configuredGuestNetwork) Binding() executor.GuestNetworkBinding { return g.profile.Binding() }

var guestKeyFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

func (g *configuredGuestNetwork) run(ctx context.Context, mode string, claim func() error) (map[string]any, error) {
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
		return g.profile.checkSeed()
	}
	if e := guard(); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(map[string]any{"mode": mode, "profile": g.profile})
	if e != nil || len(raw) > 64<<10 {
		return nil, fmt.Errorf("guest network request bound")
	}
	reply, e := g.execute(ctx, raw, guard)
	if e != nil {
		return nil, e
	}
	var r struct {
		Schema           int      `json:"schema"`
		Mode             string   `json:"mode"`
		NetplanSHA256    string   `json:"netplan_sha256"`
		XattrsSHA256     string   `json:"xattrs_sha256"`
		KeysSHA256       string   `json:"authorized_keys_sha256"`
		Fingerprints     []string `json:"authorized_key_fingerprints"`
		Changed          bool     `json:"changed"`
		Verified         bool     `json:"verified"`
		ExecutionGranted bool     `json:"execution_granted"`
	}
	if json.Unmarshal(reply, &r) != nil || r.Schema != 1 || r.Mode != mode || r.Verified != (mode != "preview") || r.ExecutionGranted || r.Changed && mode != "apply" || r.XattrsSHA256 != g.profile.Netplan.XattrsSHA256 || r.KeysSHA256 != g.profile.AuthorizedKeys.BeforeSHA256 || len(r.Fingerprints) < 1 || len(r.Fingerprints) > 8 {
		return nil, fmt.Errorf("guest network proof differs")
	}
	if mode == "preview" {
		if r.NetplanSHA256 != g.profile.Netplan.BeforeSHA256 && r.NetplanSHA256 != g.profile.Netplan.AfterSHA256 {
			return nil, fmt.Errorf("guest network preimage differs")
		}
	} else if r.NetplanSHA256 != g.profile.Netplan.AfterSHA256 {
		return nil, fmt.Errorf("guest network postimage differs")
	}
	seen := map[string]bool{}
	for _, fp := range r.Fingerprints {
		if !guestKeyFingerprint.MatchString(fp) || seen[fp] {
			return nil, fmt.Errorf("guest key fingerprint proof invalid")
		}
		seen[fp] = true
	}
	if e = guard(); e != nil {
		return nil, e
	}
	return map[string]any{"profile_sha256": g.Binding().ProfileSHA256, "configured_netplan_sha256": r.NetplanSHA256, "configured_netplan_verified": r.Verified, "authorized_key_fingerprints": r.Fingerprints, "execution_granted": false, "network_access_verified": false}, nil
}
func (g *configuredGuestNetwork) Preview(ctx context.Context) (map[string]any, error) {
	return g.run(ctx, "preview", func() error { return nil })
}
func (g *configuredGuestNetwork) Run(ctx context.Context, _ string, resume bool, claim func() error) error {
	if !resume {
		if _, e := g.run(ctx, "apply", claim); e != nil {
			return e
		}
	}
	_, e := g.run(ctx, "verify", claim)
	return e
}
