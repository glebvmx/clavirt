package libvirtbackend

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/executor"
)

// These narrow interfaces keep the byte/terminal-state protocol testable without
// substituting a local filesystem for the production libvirt transport.
type coldUploadStream interface {
	io.Writer
	Finish() error
	Abort() error
	Close() error
}

type coldUploadTarget interface {
	createFresh(name string, size int64) (coldUploadStream, error)
	verify(name string, size int64, digest string) error
}

func uploadFreshMigrationArtifact(target coldUploadTarget, vmID, opID string, f executor.ColdMigrateTransferredFile, source io.Reader) error {
	name, err := executor.ColdMigrateDestinationObject(vmID, opID, f.Rel)
	if err != nil {
		return err
	}
	if vmID == "" {
		return fmt.Errorf("invalid migration VM identity")
	}
	return uploadFreshMigrationNamedArtifact(target, name, f, source)
}

// Both cold-copy objects and a live receiving header use the same fresh raw
// O_EXCL volume/stream/remote-byte verification protocol. Each caller owns its
// stricter namespace and original-intent binding policy.
func uploadFreshMigrationNamedArtifact(target coldUploadTarget, name string, f executor.ColdMigrateTransferredFile, source io.Reader) error {
	digest, err := hex.DecodeString(f.SHA256)
	if source == nil || target == nil || name == "" || filepath.Base(name) != name || name == "." || name == ".." || f.Size < 0 || err != nil || len(digest) != sha256.Size || strings.ToLower(f.SHA256) != f.SHA256 {
		return fmt.Errorf("invalid migration upload artifact")
	}
	stream, err := target.createFresh(name, f.Size)
	if err != nil {
		return err // Never look up an existing volume and upload to it.
	}
	defer stream.Close()
	finished := false
	defer func() {
		if !finished {
			_ = stream.Abort()
		}
	}()
	h := sha256.New()
	count, err := io.Copy(io.MultiWriter(stream, h), io.LimitReader(source, f.Size))
	if err != nil {
		return err
	}
	if count != f.Size {
		return fmt.Errorf("migration upload source is shorter than manifest")
	}
	// LimitReader alone would silently accept a growing/oversized source.
	var extra [1]byte
	n, err := source.Read(extra[:])
	if n != 0 || err != io.EOF {
		return fmt.Errorf("migration upload source does not end at manifest size")
	}
	if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fmt.Errorf("migration upload source SHA256 differs from manifest")
	}
	if err = stream.Finish(); err != nil {
		return err
	}
	finished = true
	// Stream success does not establish the remote file's actual bytes.
	return target.verify(name, f.Size, f.SHA256)
}

// libvirt's blocking Send may consume a prefix without an error. Adapt it to
// io.Writer's all-bytes-or-error contract and refuse a stalled/broken sender.
func writeColdMigrationStream(send func([]byte) (int, error), p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := send(p)
		if n < 0 || n > len(p) {
			return total, fmt.Errorf("invalid migration stream write count")
		}
		total += n
		p = p[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}
