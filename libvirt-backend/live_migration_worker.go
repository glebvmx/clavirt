//go:build linux

package libvirtbackend

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/qual"
	"github.com/glebvmx/clavirt/internal/store"
)

const LiveMigrationWorkerArg = "--live-migration-worker"
const liveWorkerRequestLimit = 3 << 20

type LiveMigrationWorkerRequest struct {
	Abort     *store.LiveMigrationAbortDispatch `json:"abort,omitempty"`
	Journal   string                            `json:"journal"`
	OwnerLock string                            `json:"owner_lock"`
	Binding   store.LiveMigrationBinding        `json:"binding"`
	Dispatch  store.LiveMigrationDispatch       `json:"dispatch"`
}
type liveMigrationWorkerResponse struct {
	OperationID string `json:"operation_id"`
	WorkerID    string `json:"worker_id"`
	RPCReturned bool   `json:"rpc_returned"`
}

// The native implementation requalifies the sealed complete profile and
// call guard immediately before its ONE native call. An RPC result is not a VM
// outcome. Nil is deliberately closed before opening or changing the journal.
type liveMigrationNative func(LiveMigrationWorkerRequest, func() error) error

func ServeLiveMigrationWorker(request io.Reader, owner *os.File, out io.Writer) error {
	// Native builds require the sealed server profile and exact worker ELF.
	native, admit := nativeLiveMigrationCallbacks()
	return serveLiveMigrationWorker(request, owner, out, native, admit)
}
func serveLiveMigrationWorker(request io.Reader, owner *os.File, out io.Writer, native liveMigrationNative, admission ...func(LiveMigrationWorkerRequest) error) error {
	if native == nil || request == nil || owner == nil || out == nil {
		return fmt.Errorf("live native worker profile unqualified")
	}
	raw, err := io.ReadAll(io.LimitReader(request, liveWorkerRequestLimit+1))
	if err != nil || len(raw) > liveWorkerRequestLimit {
		return fmt.Errorf("bounded live worker request required")
	}
	var r LiveMigrationWorkerRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&r); err != nil || dec.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid live worker request")
	}
	if !filepath.IsAbs(r.Journal) || filepath.Clean(r.Journal) != r.Journal || r.Dispatch.OperationID == "" {
		return fmt.Errorf("exact private live journal required")
	}
	for _, check := range admission {
		if check != nil {
			if err = check(r); err != nil {
				return err
			}
		}
	}
	deadlineAt := r.Dispatch.Deadline
	budget := 300 * time.Second
	if r.Abort != nil {
		deadlineAt = r.Abort.Deadline
		budget = 30 * time.Second
	}
	if !deadlineAt.After(time.Now()) || deadlineAt.After(time.Now().Add(budget)) {
		return fmt.Errorf("live worker deadline expired or unbounded")
	}
	// This handler runs only in a dedicated worker process. Its own deadline
	// survives parent death; a stuck CGO RPC must not retain the owner forever.
	deadline := time.AfterFunc(time.Until(deadlineAt), func() { os.Exit(1) })
	defer deadline.Stop()
	if err = qual.ValidateInheritedExclusive(r.OwnerLock, owner); err != nil {
		return err
	}
	if err = fssecure.RequireOwnerOnly(r.Journal); err != nil {
		return err
	}
	s, err := store.Open(r.Journal)
	if err != nil {
		return err
	}
	defer s.Close()
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	workerID := hex.EncodeToString(nonce[:])
	if r.Abort != nil {
		err = s.BeginLiveMigrationAbort(r.Dispatch.OperationID, r.Binding, *r.Abort, workerID)
	} else {
		_, err = s.BeginLiveMigrationWorker(r.Dispatch.OperationID, r.Binding, r.Dispatch, workerID)
	}
	if err != nil {
		return err
	}
	guard := func() error {
		if err := qual.ValidateInheritedExclusive(r.OwnerLock, owner); err != nil {
			return err
		}
		if r.Abort != nil {
			return s.CheckLiveMigrationAbort(r.Dispatch.OperationID, r.Binding, workerID)
		}
		return s.CheckLiveMigrationWorker(r.Dispatch.OperationID, r.Binding, workerID)
	}
	if err = guard(); err != nil {
		return err
	}
	if err = native(r, guard); err != nil {
		return fmt.Errorf("live native worker failed; reconcile original attempt")
	}
	return json.NewEncoder(out).Encode(liveMigrationWorkerResponse{OperationID: r.Dispatch.OperationID, WorkerID: workerID, RPCReturned: true})
}

// RunLiveMigrationWorker pins the existing executable FD and inherits the sole
// CP owner lease. The bounded child is killed AND reaped on timeout. Killing a
// client does not cancel its hypervisor job: the original journal fence stays.
// A parent crash leaves the inherited lease in the child until its exit. This
// function never retries, calls AbortJob, records acceptance or clears a fence.
func RunLiveMigrationWorker(ctx context.Context, executable, owner *os.File, r LiveMigrationWorkerRequest, guard func() error) error {
	if executable == nil || owner == nil || guard == nil {
		return fmt.Errorf("pinned executable/owner/guard required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := qual.ValidateInheritedExclusive(r.OwnerLock, owner); err != nil {
		return err
	}
	st, err := executable.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("pinned live executable invalid")
	}
	if err = r.Binding.Validate(); err != nil {
		return err
	}
	if err = r.Dispatch.Spec.Validate(); err != nil {
		return err
	}
	deadlineAt := r.Dispatch.Deadline
	budget := 300 * time.Second
	if r.Abort != nil {
		deadlineAt = r.Abort.Deadline
		budget = 30 * time.Second
	}
	if !deadlineAt.After(time.Now()) || deadlineAt.After(time.Now().Add(budget)) {
		return fmt.Errorf("live worker deadline expired or unbounded")
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > liveWorkerRequestLimit {
		return fmt.Errorf("invalid live worker request")
	}
	// Retain the original reservation deadline, never start a fresh timeout on retry.
	bounded, cancel := context.WithDeadline(ctx, deadlineAt)
	defer cancel()
	if err = guard(); err != nil {
		return err
	}
	rd, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	defer rd.Close()
	defer wr.Close()
	cmd := exec.CommandContext(bounded, "/proc/self/fd/5", LiveMigrationWorkerArg)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "G6_LIBVIRT_LIVE=1"}
	cmd.ExtraFiles = []*os.File{rd, owner, executable}
	cmd.WaitDelay = time.Second
	var stdout migrationWorkerOutput
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("live worker could not start")
	}
	rd.Close()
	sent := make(chan error, 1)
	go func() { _, e := wr.Write(raw); wr.Close(); sent <- e }()
	waitErr := cmd.Wait()
	wr.Close()
	sendErr := <-sent
	if waitErr != nil || sendErr != nil || bounded.Err() != nil {
		return fmt.Errorf("live worker stopped or timed out; native outcome unknown")
	}
	var response liveMigrationWorkerResponse
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&response); err != nil || dec.Decode(new(any)) != io.EOF || !response.RPCReturned || response.OperationID != r.Dispatch.OperationID || len(response.WorkerID) != 32 {
		return fmt.Errorf("live worker response invalid; reconcile original attempt")
	}
	// Validate receipt attribution, without turning this local observation into an outcome.
	s, err := store.Open(r.Journal)
	if err != nil {
		return err
	}
	defer s.Close()
	d, err := s.LiveMigrationDispatch(r.Dispatch.OperationID)
	if err != nil || !reflect.DeepEqual(d, r.Dispatch) {
		return fmt.Errorf("live worker original reservation changed")
	}
	if r.Abort != nil {
		return s.CheckLiveMigrationAbort(r.Dispatch.OperationID, r.Binding, response.WorkerID)
	}
	if err = s.CheckLiveMigrationWorker(r.Dispatch.OperationID, r.Binding, response.WorkerID); err != nil {
		return err
	}
	return nil
}
