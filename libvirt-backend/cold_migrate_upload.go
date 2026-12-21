//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"sync"

	"github.com/glebvmx/clavirt/internal/executor"
	"libvirt.org/go/libvirt"
)

type coldUploadNode struct {
	node         *coldDefinitionNode
	mu           sync.Mutex
	beforeCreate func() error
}

var _ executor.ColdMigrateUploadNode = (*coldUploadNode)(nil)
var _ executor.ColdMigrateCopyNode = (*coldUploadNode)(nil)

// OpenColdMigrateUploadNode shares the secure TLS, physical UUID and exact dir
// pool guards with definition. No SSH, local path write or fallback is used.
func OpenColdMigrateUploadNode(d executor.ColdMigrateDestination) (executor.ColdMigrateUploadNode, error) {
	return OpenColdMigrateCopyNode(d)
}
func OpenColdMigrateCopyNode(d executor.ColdMigrateDestination) (executor.ColdMigrateCopyNode, error) {
	n, err := openColdMigrateDefinitionNode(d)
	if err != nil {
		return nil, err
	}
	return &coldUploadNode{node: n}, nil
}

func (n *coldUploadNode) Identity() (executor.ColdMigrateNodeIdentity, error) {
	return n.node.Identity()
}
func (n *coldUploadNode) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.node.Close()
}
func (n *coldUploadNode) UploadFresh(_ context.Context, vmID, opID string, f executor.ColdMigrateTransferredFile, source io.Reader) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return uploadFreshMigrationArtifact(n, vmID, opID, f, source)
}

func (n *coldUploadNode) verify(name string, size int64, digest string) error {
	return n.node.VerifyFile(name, size, digest)
}
func (n *coldUploadNode) VerifyFile(name string, size int64, digest string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.node.VerifyFile(name, size, digest)
}

func (n *coldUploadNode) createFresh(name string, size int64) (coldUploadStream, error) {
	if err := n.node.pool.Refresh(0); err != nil {
		return nil, err
	}
	info, err := n.node.pool.GetInfo()
	if err != nil {
		return nil, err
	}
	if info.Available < uint64(size) {
		return nil, fmt.Errorf("destination has insufficient bytes for migration artifact")
	}
	// Raw is an opaque byte container, including when the content is a qcow2
	// image. Upload/refresh discovers its resulting format; no image conversion.
	var spec struct {
		XMLName    xml.Name `xml:"volume"`
		Name       string   `xml:"name"`
		Capacity   int64    `xml:"capacity"`
		Allocation int64    `xml:"allocation"`
		Target     struct {
			Format struct {
				Type string `xml:"type,attr"`
			} `xml:"format"`
			Permissions struct {
				Mode string `xml:"mode"`
			} `xml:"permissions"`
		} `xml:"target"`
	}
	spec.Name, spec.Capacity = name, size
	spec.Target.Format.Type, spec.Target.Permissions.Mode = "raw", "0600"
	text, err := xml.Marshal(spec)
	if err != nil {
		return nil, err
	}
	// Directory-pool raw creation checks the path and opens O_CREAT|O_EXCL.
	// A collision, including an orphan from a lost reply, is a hard refusal.
	if n.beforeCreate != nil {
		if err = n.beforeCreate(); err != nil {
			return nil, err
		}
	}
	vol, err := n.node.pool.StorageVolCreateXML(string(text), 0)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = vol.Free()
		}
	}()
	path, err := vol.GetPath()
	if err != nil || path != filepath.Join(n.node.dest.StorageRoot, name) {
		return nil, fmt.Errorf("created migration volume path is not the configured target")
	}
	stream, err := n.node.peer.Conn.NewStream(0)
	if err != nil {
		return nil, err
	}
	if err = vol.Upload(stream, 0, uint64(size), 0); err != nil {
		_ = stream.Abort()
		_ = stream.Free()
		return nil, err
	}
	ok = true
	return &coldNativeUploadStream{stream: stream, vol: vol}, nil
}

type coldNativeUploadStream struct {
	stream *libvirt.Stream
	vol    *libvirt.StorageVol
}

func (s *coldNativeUploadStream) Write(p []byte) (int, error) {
	return writeColdMigrationStream(s.stream.Send, p)
}
func (s *coldNativeUploadStream) Finish() error { return s.stream.Finish() }
func (s *coldNativeUploadStream) Abort() error  { return s.stream.Abort() }
func (s *coldNativeUploadStream) Close() error {
	err := s.stream.Free()
	_ = s.vol.Free()
	return err
}
