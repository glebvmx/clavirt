//go:build linux

package libvirtbackend

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/fssecure"
)

// Server-only bounded stage profile. No command, certificate bytes, flags or
// source/destination XML can be supplied by the staff HTTP request.
type LivePrecopyProfile struct {
	Schema                      int                            `json:"schema"`
	Environment                 string                         `json:"environment"`
	UUID                        string                         `json:"uuid"`
	Nodes                       executor.ColdMigrateNodeConfig `json:"nodes"`
	WorkerSHA256                string                         `json:"worker_sha256"`
	PeerSSHConfig               string                         `json:"peer_ssh_config"`
	PeerSSHConfigSHA256         string                         `json:"peer_ssh_config_sha256"`
	GuestAlias                  string                         `json:"guest_alias"`
	GuestAddress                string                         `json:"guest_address"`
	GuestMarkerPath             string                         `json:"guest_marker_path"`
	GuestMarkerSHA256           string                         `json:"guest_marker_sha256"`
	PeerAlias                   string                         `json:"peer_alias"`
	ManifestPath                string                         `json:"manifest_path"`
	SourceManifestSHA256        string                         `json:"source_manifest_sha256"`
	DestinationManifestSHA256   string                         `json:"destination_manifest_sha256"`
	SourceQEMUConfigSHA256      string                         `json:"source_qemu_config_sha256"`
	DestinationQEMUConfigSHA256 string                         `json:"destination_qemu_config_sha256"`
	MigrationPort               int                            `json:"migration_port"`
	DisksPort                   int                            `json:"disks_port"`
}

var livePrecopyAlias = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func (p LivePrecopyProfile) Validate() error {
	if p.Schema != 1 || p.Environment != "stage" {
		return fmt.Errorf("only an explicit bounded stage live profile is supported")
	}
	uuid, err := executor.ParseAllowHostMutateUUID(p.UUID)
	if err != nil || uuid != p.UUID || uuid == "00000000-0000-0000-0000-000000000000" {
		return fmt.Errorf("exact live profile UUID required")
	}
	if err = p.Nodes.Validate(); err != nil {
		return err
	}
	u, _ := url.Parse(p.Nodes.Destination.Endpoint)
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() || ip.String() != u.Hostname() {
		return fmt.Errorf("live profile requires a literal private IPv4 peer")
	}
	for _, hash := range []string{p.WorkerSHA256, p.PeerSSHConfigSHA256, p.SourceManifestSHA256, p.DestinationManifestSHA256, p.SourceQEMUConfigSHA256, p.DestinationQEMUConfigSHA256} {
		if !livePrecopyDigest(hash) {
			return fmt.Errorf("live profile artifact pins invalid")
		}
	}
	for _, path := range []string{p.PeerSSHConfig, p.ManifestPath} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return fmt.Errorf("live profile private paths invalid")
		}
	}
	guestIP := net.ParseIP(p.GuestAddress)
	if !livePrecopyAlias.MatchString(p.GuestAlias) || guestIP == nil || guestIP.To4() == nil || !guestIP.IsPrivate() || guestIP.String() != p.GuestAddress || !filepath.IsAbs(p.GuestMarkerPath) || filepath.Clean(p.GuestMarkerPath) != p.GuestMarkerPath || !strings.HasPrefix(p.GuestMarkerPath, "/var/tmp/clavirt-m04-") || !livePrecopyDigest(p.GuestMarkerSHA256) {
		return fmt.Errorf("bounded stage guest identity/DATA oracle required")
	}
	if !livePrecopyAlias.MatchString(p.PeerAlias) || p.MigrationPort <= 1024 || p.MigrationPort > 65535 || p.DisksPort <= 1024 || p.DisksPort > 65535 || p.DisksPort == p.MigrationPort {
		return fmt.Errorf("live profile alias/ports invalid")
	}
	return nil
}
func LoadLivePrecopyProfile(path string) (*LivePrecopyProfile, error) {
	if path == "" {
		return nil, nil
	}
	if err := fssecure.RequireOwnerOnly(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return nil, fmt.Errorf("bounded regular live profile required")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("private live profile required")
	}
	dec := json.NewDecoder(io.LimitReader(f, 64<<10))
	dec.DisallowUnknownFields()
	var p LivePrecopyProfile
	if err = dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid live profile")
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("one bounded live profile required")
	}
	if err = p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}
