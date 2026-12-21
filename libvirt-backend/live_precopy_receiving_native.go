//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
)

type livePrecopyReceived struct {
	node         *coldUploadNode
	path, digest string
	bytes        int64
}

// Only the already-consumed original worker may prepare its receiving image.
// Reuse the cold uploader's raw O_EXCL creation, then upload a locally generated
// bounded empty qcow2 header and verify remote bytes. Direct qcow2 pool creation
// uses a check-then-qemu-img-create path; Migrate3 may adopt existing images.
// Neither is used as the creation/ownership proof here. No retry or deletion.
func (n *nativePrecopySession) createReceiving(ctx context.Context, r LiveMigrationWorkerRequest, guard func() error) error {
	n.receivingMu.Lock()
	defer n.receivingMu.Unlock()
	if n.receivingAttempted {
		return fmt.Errorf("receiving preparation already attempted; reconcile original dispatch")
	}
	n.receivingAttempted = true
	if guard == nil {
		return fmt.Errorf("original live worker guard required")
	}
	if err := n.plan.checkReceivingBinding(r); err != nil {
		return err
	}
	bounded, cancel := context.WithDeadline(ctx, n.plan.ValidUntil)
	defer cancel()
	if err := guard(); err != nil {
		return err
	}
	capacity, err := n.checkResources(bounded)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "clavirt-live-empty-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir) // Only this freshly-created private empty-image scratch.
	file, err := os.CreateTemp(dir, "empty-")
	if err != nil {
		return err
	}
	defer file.Close()
	// qemu-img only writes our pinned FD, never a VM/source/backing pathname.
	cmd := exec.CommandContext(bounded, "/usr/bin/qemu-img", "create", "-f", "qcow2", "/proc/self/fd/3", fmt.Sprint(capacity))
	cmd.ExtraFiles = []*os.File{file}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("empty receiving header generation failed")
	}
	info, err := importvm.ProbeImage(bounded, file.Name(), "qcow2")
	if err != nil || info.VirtualSize != int64(capacity) || info.BackingFilename != "" || info.BackingFormat != "" {
		return fmt.Errorf("empty receiving image layout differs")
	}
	st, err := file.Stat()
	if err != nil || st.Size() <= 0 || st.Size() > 16<<20 {
		return fmt.Errorf("receiving header size outside bound")
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	hash := sha256.New()
	if _, err = io.Copy(hash, file); err != nil {
		return err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	node, err := openColdMigrateDefinitionNode(n.plan.Nodes.Destination)
	if err != nil {
		return err
	}
	upload := &coldUploadNode{node: node}
	upload.beforeCreate = func() error {
		if err := bounded.Err(); err != nil {
			return err
		}
		if err := n.plan.fresh(); err != nil {
			return err
		}
		return guard()
	}
	retained := false
	defer func() {
		if !retained {
			upload.Close()
		}
	}()
	if err = bounded.Err(); err != nil {
		return err
	}
	if err = guard(); err != nil {
		return err
	}
	manifest := executor.ColdMigrateTransferredFile{Size: st.Size(), SHA256: digest}
	if err = uploadFreshMigrationNamedArtifact(upload, filepath.Base(n.plan.DestinationDisk), manifest, file); err != nil {
		return fmt.Errorf("receiving creation/upload uncertain; reconcile original dispatch without retry")
	}
	n.receiving = &livePrecopyReceived{node: upload, path: n.plan.DestinationDisk, digest: digest, bytes: st.Size()}
	retained = true
	if err = bounded.Err(); err != nil {
		return err
	}
	return guard() // A known file is still retained on subsequent failure.
}
