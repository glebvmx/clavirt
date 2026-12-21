//go:build cgo && libvirt

package libvirtbackend

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/executor"
	"libvirt.org/go/libvirt"
)

type coldDefinitionNode struct {
	peer *Backend
	dest executor.ColdMigrateDestination
	pool *libvirt.StoragePool
	uuid string
}

func OpenColdMigrateDefinitionNode(d executor.ColdMigrateDestination) (executor.ColdMigrateDefinitionNode, error) {
	return openColdMigrateDefinitionNode(d)
}

func openColdMigrateDefinitionNode(d executor.ColdMigrateDestination) (*coldDefinitionNode, error) {
	if err := d.CheckPKI(); err != nil {
		return nil, err
	}
	b, err := Open(d.URI())
	if err != nil {
		return nil, err
	}
	valid := false
	defer func() {
		if !valid {
			_ = b.Close()
		}
	}()
	secure, err := b.Conn.IsSecure()
	if err != nil || !secure {
		return nil, fmt.Errorf("definition transport is not secure")
	}
	encrypted, err := b.Conn.IsEncrypted()
	if err != nil || !encrypted {
		return nil, fmt.Errorf("definition transport is not encrypted")
	}
	id, err := b.HostUUID()
	if err != nil {
		return nil, err
	}
	if id != d.HostUUID {
		return nil, fmt.Errorf("definition physical node mismatch")
	}
	pool, err := b.Conn.LookupStoragePoolByName(d.StoragePool)
	if err != nil {
		return nil, err
	}
	text, err := pool.GetXMLDesc(0)
	if err != nil {
		_ = pool.Free()
		return nil, err
	}
	var spec struct {
		Type   string `xml:"type,attr"`
		Target struct {
			Path string `xml:"path"`
		} `xml:"target"`
	}
	if err = xml.Unmarshal([]byte(text), &spec); err != nil || spec.Type != "dir" || strings.TrimSpace(spec.Target.Path) != d.StorageRoot {
		_ = pool.Free()
		return nil, fmt.Errorf("definition pool root mismatch")
	}
	valid = true
	return &coldDefinitionNode{peer: b, dest: d, pool: pool, uuid: id}, nil
}

func (n *coldDefinitionNode) Identity() (executor.ColdMigrateNodeIdentity, error) {
	return executor.ColdMigrateNodeIdentity{ID: n.dest.ID, HostUUID: n.uuid}, nil
}
func (n *coldDefinitionNode) Close() error { _ = n.pool.Free(); return n.peer.Close() }

func (n *coldDefinitionNode) VerifyFile(name string, size int64, wantSHA string) error {
	if filepath.Base(name) != name || size < 0 {
		return fmt.Errorf("invalid destination artifact")
	}
	if err := n.pool.Refresh(0); err != nil {
		return err
	}
	vol, err := n.pool.LookupStorageVolByName(name)
	if err != nil {
		return err
	}
	defer vol.Free()
	path, err := vol.GetPath()
	if err != nil {
		return err
	}
	if path != filepath.Join(n.dest.StorageRoot, name) {
		return fmt.Errorf("destination volume path mismatch")
	}
	stream, err := n.peer.Conn.NewStream(0)
	if err != nil {
		return err
	}
	defer stream.Free()
	finished := false
	defer func() {
		if !finished {
			_ = stream.Abort()
		}
	}()
	if err = vol.Download(stream, 0, 0, 0); err != nil {
		return err
	}
	h := sha256.New()
	var count int64
	var sinkErr error
	err = stream.RecvAll(func(_ *libvirt.Stream, data []byte) (int, error) {
		if int64(len(data)) > size-count {
			sinkErr = fmt.Errorf("destination artifact exceeds expected byte length")
			return 0, sinkErr
		}
		count += int64(len(data))
		return h.Write(data)
	})
	if err != nil {
		finished = true // RecvAll already aborted the stream on failure.
	}
	if sinkErr != nil {
		return sinkErr
	}
	if err != nil {
		return err
	}
	if count != size || hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return fmt.Errorf("destination artifact size or SHA256 mismatch")
	}
	if err = stream.Finish(); err != nil {
		return err
	}
	finished = true
	return nil
}

func (n *coldDefinitionNode) Observe(uuid, name string) (executor.ColdMigrateDefinitionObservation, error) {
	var out executor.ColdMigrateDefinitionObservation
	u, err := n.peer.LookupByUUID(uuid)
	if err != nil {
		return out, err
	}
	v, err := n.peer.Lookup(name)
	if err != nil {
		return out, err
	}
	if !u.Present && !v.Present {
		return out, nil
	}
	if !u.Present || !v.Present || u.UUID != uuid || v.UUID != uuid || u.Name != name || v.Name != name {
		return out, fmt.Errorf("destination identity collision")
	}
	text, err := n.peer.GetImportXML(uuid)
	if err != nil {
		return out, err
	}
	dom, err := n.peer.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return out, err
	}
	defer dom.Free()
	auto, once, err := readMigrationBootFlags(n.peer.Conn.GetLibVersion, dom.GetAutostart, dom.GetAutostartOnce)
	if err != nil {
		return out, err
	}
	return executor.ColdMigrateDefinitionObservation{Present: true, Autostart: auto, AutostartOnce: once, UUID: u.UUID, Name: u.Name, State: u.State, XML: text}, nil
}

func (n *coldDefinitionNode) DefineOnly(text string) (string, error) {
	return n.peer.DefineXMLOnly(text)
}

// Read-only pool budget. Each exclusive create also checks capacity afresh.
func (n *coldDefinitionNode) CheckCapacity(bytes int64) error {
	if bytes < 0 {
		return fmt.Errorf("negative target capacity")
	}
	if err := n.pool.Refresh(0); err != nil {
		return err
	}
	info, err := n.pool.GetInfo()
	if err != nil {
		return err
	}
	if info.Available < uint64(bytes) {
		return fmt.Errorf("restore target capacity insufficient")
	}
	return nil
}
