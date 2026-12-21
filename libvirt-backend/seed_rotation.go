package libvirtbackend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"github.com/glebvmx/clavirt/internal/executor"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// SeedRotationProfile permits a fixed-width public-key substitution in one
// private, unshared ISO of an existing stopped prepared copy. No arbitrary
// uploaded bytes, XML changes, power, disk-image edits or original source access.
type SeedRotationProfile struct {
	Source          LocalBackupSource `json:"source"`
	UUID            string            `json:"uuid"`
	Name            string            `json:"name"`
	ExpectedVersion int               `json:"expected_version"`
	XMLSHA256       string            `json:"xml_sha256"`
	Path            string            `json:"path"`
	Bytes           int64             `json:"bytes"`
	Device          uint64            `json:"device"`
	Inode           uint64            `json:"inode"`
	UID             uint32            `json:"uid"`
	GID             uint32            `json:"gid"`
	BeforeSHA256    string            `json:"before_sha256"`
	AfterSHA256     string            `json:"after_sha256"`
	OldKey          string            `json:"old_key"`
	NewKey          string            `json:"new_key"`
	Matches         int               `json:"matches"`
}

func publicEd25519(s string) bool {
	if strings.ContainsAny(s, "\r\n\x00\t") || strings.TrimSpace(s) != s {
		return false
	}
	f := strings.Fields(s)
	if len(f) < 2 || f[0] != "ssh-ed25519" {
		return false
	}
	b, e := base64.StdEncoding.DecodeString(f[1])
	return e == nil && len(b) == 51 && bytes.Equal(b[:19], append([]byte{0, 0, 0, 11}, append([]byte("ssh-ed25519"), 0, 0, 0, 32)...))
}
func (p SeedRotationProfile) Validate() error {
	id, e := executor.ParseAllowHostMutateUUID(p.UUID)
	if p.Source.Validate() != nil || e != nil || id != p.UUID || p.UUID == executor.DemoLibvirtUUID || p.UUID == executor.ReservedALibvirtUUID || p.UUID == executor.ReservedCLibvirtUUID || p.UUID == executor.ReservedBLibvirtUUID || p.UUID == "00000000-0000-0000-0000-000000000000" || !backupLocalName.MatchString(p.Name) || p.Name == executor.DemoName || p.ExpectedVersion < 1 {
		return fmt.Errorf("invalid seed copy binding")
	}
	if p.Path != filepath.Join(p.Source.Root, "copy-"+p.UUID+"-cidata.iso") || p.Bytes < 32774 || p.Bytes > 4<<20 || p.Inode == 0 || !copyHash.MatchString(p.XMLSHA256) || !copyHash.MatchString(p.BeforeSHA256) || !copyHash.MatchString(p.AfterSHA256) || p.BeforeSHA256 == p.AfterSHA256 {
		return fmt.Errorf("invalid seed file pins")
	}
	if !publicEd25519(p.OldKey) || !publicEd25519(p.NewKey) || len(p.NewKey) > len(p.OldKey) || len(p.OldKey) > 512 || strings.Fields(p.OldKey)[1] == strings.Fields(p.NewKey)[1] || p.Matches < 1 || p.Matches > 8 {
		return fmt.Errorf("invalid bounded public key rotation")
	}
	return nil
}
func (p SeedRotationProfile) Binding() executor.SeedRotationBinding {
	b, _ := json.Marshal(p)
	return executor.SeedRotationBinding{ProfileSHA256: fmt.Sprintf("%x", sha256.Sum256(b)), VMID: p.UUID, UUID: p.UUID, Name: p.Name, NodeID: p.Source.ID, HostUUID: p.Source.HostUUID, ExpectedVersion: p.ExpectedVersion}
}

type seedRotation struct {
	profile  SeedRotationProfile
	physical func() error
}

func NewSeedRotation(p SeedRotationProfile, physical func() error) (executor.ConfiguredSeedRotation, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if physical == nil {
		return nil, fmt.Errorf("seed physical guard required")
	}
	return &seedRotation{p, physical}, nil
}
func (s *seedRotation) Binding() executor.SeedRotationBinding { return s.profile.Binding() }
func (p SeedRotationProfile) replacement(before []byte, st *syscall.Stat_t) ([]byte, error) {
	if seedHash(before) != p.BeforeSHA256 || st.Ino != p.Inode {
		return nil, fmt.Errorf("seed preimage drift")
	}
	if !bytes.Equal(before[32769:32774], []byte("CD001")) || bytes.Count(before, []byte(p.OldKey)) != p.Matches {
		return nil, fmt.Errorf("seed ISO/public-key preimage differs")
	}
	after := bytes.ReplaceAll(before, []byte(p.OldKey), []byte(p.NewKey+strings.Repeat(" ", len(p.OldKey)-len(p.NewKey))))
	if seedHash(after) != p.AfterSHA256 || bytes.Contains(after, []byte(strings.Fields(p.OldKey)[1])) {
		return nil, fmt.Errorf("seed replacement hash or revocation differs")
	}
	return after, nil
}
func (s *seedRotation) Preview(ctx context.Context) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.physical(); err != nil {
		return nil, err
	}
	p := s.profile
	before, st, err := p.read()
	if err != nil {
		return nil, err
	}
	after, err := p.replacement(before, st)
	if err != nil {
		return nil, err
	}
	changed := 0
	for i := range before {
		if before[i] != after[i] {
			changed++
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = s.physical(); err != nil {
		return nil, err
	}
	return map[string]any{"profile_sha256": p.Binding().ProfileSHA256, "vm_id": p.UUID, "expected_version": p.ExpectedVersion, "path": p.Path, "before_sha256": p.BeforeSHA256, "after_sha256": p.AfterSHA256, "bytes": p.Bytes, "changed_bytes": changed, "replacements": p.Matches, "execution_granted": false, "guest_keys_revoked": false}, nil
}
func (p SeedRotationProfile) checkXML(raw string) error {
	if fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) != p.XMLSHA256 {
		return fmt.Errorf("seed domain XML drift")
	}
	var g copyGuest
	if xml.Unmarshal([]byte(raw), &g) != nil || g.UUID != p.UUID || g.Name != p.Name || len(g.NICs) != 1 || g.NICs[0].Link.State != "down" {
		return fmt.Errorf("seed requires pinned disconnected copy")
	}
	found := 0
	for _, d := range g.Disks {
		if d.Source.File == p.Path {
			if d.Type != "file" || d.Device != "cdrom" || d.Driver.Type != "raw" || d.Readonly == nil {
				return fmt.Errorf("seed target is not readonly raw CDROM")
			}
			found++
		}
	}
	if found != 1 {
		return fmt.Errorf("seed CDROM mapping differs")
	}
	return nil
}
func (p SeedRotationProfile) read() (data []byte, st *syscall.Stat_t, err error) {
	root, e := os.Lstat(p.Source.Root)
	if e != nil {
		return nil, nil, e
	}
	rootStat, ok := root.Sys().(*syscall.Stat_t)
	if !ok || !root.IsDir() || rootStat.Uid != uint32(os.Geteuid()) || root.Mode().Perm()&0022 != 0 {
		return nil, nil, fmt.Errorf("seed root is not private to the daemon owner")
	}
	actual, e := filepath.EvalSymlinks(p.Path)
	if e != nil || actual != p.Path {
		return nil, nil, fmt.Errorf("seed noncanonical path")
	}
	f, e := os.OpenFile(p.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return nil, nil, e
	}
	st, ok = info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Nlink != 1 || info.Size() != p.Bytes || info.Mode().Perm() != 0600 || st.Uid != p.UID || st.Gid != p.GID || uint64(st.Dev) != p.Device {
		return nil, nil, fmt.Errorf("seed file identity or mode drift")
	}
	data, e = io.ReadAll(io.LimitReader(f, p.Bytes+1))
	if e != nil || int64(len(data)) != p.Bytes {
		return nil, nil, fmt.Errorf("seed read failed")
	}
	return data, st, nil
}
func seedHash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func copySeedXattrs(from, to string) error {
	n, e := unix.Listxattr(from, nil)
	if e != nil {
		return e
	}
	keys := make([]byte, n)
	n, e = unix.Listxattr(from, keys)
	if e != nil {
		return e
	}
	for _, k := range strings.Split(string(keys[:n]), "\x00") {
		if k == "" {
			continue
		}
		n, e := unix.Getxattr(from, k, nil)
		if e != nil {
			return e
		}
		v := make([]byte, n)
		n, e = unix.Getxattr(from, k, v)
		if e != nil {
			return e
		}
		if e = unix.Setxattr(to, k, v[:n], 0); e != nil {
			return e
		}
	}
	return nil
}
func (s *seedRotation) Run(ctx context.Context, op string, resume bool, claim func() error) error {
	p := s.profile
	guard := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := claim(); e != nil {
			return e
		}
		return s.physical()
	}
	if e := guard(); e != nil {
		return e
	}
	before, st, e := p.read()
	if e != nil {
		return e
	}
	if seedHash(before) == p.AfterSHA256 {
		if !resume {
			return fmt.Errorf("seed already changed outside this intent")
		}
		return guard()
	}
	after, e := p.replacement(before, st)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(p.Source.Root, ".seed-key-rotation-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if e = f.Chown(int(p.UID), int(p.GID)); e != nil {
		return e
	}
	if _, e = f.Write(after); e != nil {
		return e
	}
	if e = copySeedXattrs(p.Path, tmp); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = guard(); e != nil {
		return e
	}
	actual, current, e := p.read()
	if e != nil {
		return e
	}
	if current.Ino != st.Ino || !bytes.Equal(actual, before) {
		return fmt.Errorf("seed changed before publication")
	}
	if e = os.Rename(tmp, p.Path); e != nil {
		return e
	}
	dir, e := os.Open(p.Source.Root)
	if e != nil {
		return e
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return e
	}
	if e = guard(); e != nil {
		return e
	}
	actual, _, e = p.read()
	if e != nil {
		return e
	}
	if seedHash(actual) != p.AfterSHA256 {
		return fmt.Errorf("seed postimage differs")
	}
	return nil
}
