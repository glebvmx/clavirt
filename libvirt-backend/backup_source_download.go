package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

type BackupSourceReadReceipt struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type exactBackupSink struct {
	writer      io.Writer
	hash        hash.Hash
	size, count int64
}

func (w *exactBackupSink) Write(p []byte) (int, error) {
	if int64(len(p)) > w.size-w.count {
		return 0, fmt.Errorf("backup source exceeds expected physical bytes")
	}
	n, err := w.writer.Write(p)
	if n < 0 || n > len(p) {
		return 0, fmt.Errorf("invalid backup sink write count")
	}
	if n > 0 {
		_, _ = w.hash.Write(p[:n])
		w.count += int64(n)
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

// DownloadBackupSource is an internal raw read, not backup admission/sealing.
// Caller must hold/recheck the journal VM fence and preserve partial outputs.
func (c ColdMigrationWorkerConfig) DownloadBackupSource(ctx context.Context, d executor.ColdMigrateDestination, vm domain.VmRecord, source executor.BackupSourceObservation, path string, sink io.Writer) (BackupSourceReadReceipt, error) {
	var receipt BackupSourceReadReceipt
	if err := c.Validate(); err != nil {
		return receipt, err
	}
	if err := backupSourceBinding(d, vm); err != nil {
		return receipt, err
	}
	if _, err := validateBackupSourceResponse(d, vm, &source); err != nil {
		return receipt, err
	}
	var file *executor.BackupSourceFile
	for i := range source.Files {
		if source.Files[i].SourcePath == path {
			if file != nil {
				return receipt, fmt.Errorf("ambiguous backup source file")
			}
			file = &source.Files[i]
		}
	}
	if file == nil || file.PhysicalBytes <= 0 || filepath.Dir(path) != d.StorageRoot || filepath.Clean(path) != path || sink == nil {
		return receipt, fmt.Errorf("backup file outside observed source manifest")
	}
	n := coldWorkerNode{config: c, dest: d}
	return n.downloadBackupRaw(ctx, coldWorkerRequest{Method: "backup-download", VM: vm, Name: filepath.Base(path), File: executor.ColdMigrateTransferredFile{Size: file.PhysicalBytes}, MetadataSHA256: source.MetadataSHA256}, file.PhysicalBytes, sink)
}
func (n *coldWorkerNode) downloadBackupRaw(parent context.Context, r coldWorkerRequest, size int64, sink io.Writer) (out BackupSourceReadReceipt, err error) {
	if err = n.config.Validate(); err != nil {
		return out, err
	}
	if size <= 0 || sink == nil {
		return out, fmt.Errorf("invalid backup raw sink/size")
	}
	ctx, cancel := context.WithTimeout(parent, n.config.TransferTimeout)
	defer cancel()
	r.Version = 1
	r.Destination = n.dest
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > migrationWorkerLimit {
		return out, fmt.Errorf("invalid backup worker request")
	}
	rd, wr, err := os.Pipe()
	if err != nil {
		return out, err
	}
	defer rd.Close()
	defer wr.Close()
	cmd := exec.CommandContext(ctx, n.config.Executable, ColdMigrationWorkerArg)
	if n.command != nil {
		cmd = n.command(ctx)
	}
	cmd.ExtraFiles = []*os.File{rd}
	w := &exactBackupSink{writer: sink, hash: sha256.New(), size: size}
	cmd.Stdout = w
	cmd.Stderr = io.Discard
	if n.command == nil {
		cmd.Env = []string{"LANG=C", "LC_ALL=C", "G6_LIBVIRT_LIVE=1"}
		if r.LocalBackup != nil || r.ImportedBackup != nil {
			cmd.Env = append(cmd.Env, "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
		}
	}
	if err = cmd.Start(); err != nil {
		return out, fmt.Errorf("backup worker could not start")
	}
	_ = rd.Close()
	sent := make(chan error, 1)
	go func() { _, err := wr.Write(raw); _ = wr.Close(); sent <- err }()
	waitErr := cmd.Wait()
	_ = wr.Close()
	requestErr := <-sent
	if waitErr != nil || requestErr != nil || ctx.Err() != nil {
		return out, fmt.Errorf("backup source worker failed or timed out; partial output not complete")
	}
	if w.count != size {
		return out, fmt.Errorf("backup source ended before physical byte length")
	}
	return BackupSourceReadReceipt{Size: w.count, SHA256: hex.EncodeToString(w.hash.Sum(nil))}, nil
}
