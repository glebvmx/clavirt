//go:build linux

package libvirtbackend

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

const SecurityGroupLinkWorkerArg = "--security-group-link-worker"

type SecurityGroupLinkWorkerRequest struct {
	OperationID string                         `json:"operation_id"`
	Profile     securitygroup.ServerProfile    `json:"profile"`
	Cold        *securitygroup.LinkColdProfile `json:"cold,omitempty"`
}

type sgLinkNative interface {
	Snapshot(context.Context, store.SecurityGroupLinkPlan) (securitygroup.LinkSnapshot, error)
	Fragment(store.SecurityGroupLinkPlan) (string, error)
	UpdateLive(string) error
	Close() error
}
type sgLinkNativeFactory func(securitygroup.ServerProfile) (sgLinkNative, error)

// ServeSecurityGroupLinkWorker consumes private inherited FDs only. No HTTP
// client can submit XML, a DB path, raw proof, flags or a worker command.
func ServeSecurityGroupLinkWorker(request io.Reader, lock *os.File, out io.Writer) error {
	return serveSGLinkWorker(request, lock, out, openSGLinkNative)
}

type sgLinkLease interface {
	WithInheritedPolicy(context.Context, *os.File, *securitygroup.Plan, func() error, func(*os.File) error) error
}

func serveSGLinkWorker(request io.Reader, lock *os.File, out io.Writer, open sgLinkNativeFactory) error {
	return serveSGLinkWorkerWithKernel(request, lock, out, open, func(p securitygroup.ServerProfile) (sgLinkLease, error) {
		return securitygroup.NewKernel(p.Namespace, "/usr/sbin/nft", p.NFTSHA256)
	})
}
func serveSGLinkWorkerWithKernel(request io.Reader, lock *os.File, out io.Writer, open sgLinkNativeFactory, newKernel func(securitygroup.ServerProfile) (sgLinkLease, error)) error {
	raw, err := io.ReadAll(io.LimitReader(request, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		return fmt.Errorf("bounded native link worker request required")
	}
	var r SecurityGroupLinkWorkerRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&r); err != nil || decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid native link worker request")
	}
	if r.Cold != nil {
		return serveSGLinkColdWorker(r, lock, out, openSGLinkColdNative, newKernel)
	}
	digest, err := r.Profile.Digest()
	if err != nil || r.Profile.Schema != 2 || r.OperationID == "" || lock == nil || open == nil {
		return fmt.Errorf("native link worker authority absent")
	}
	if err = fssecure.RequireOwnerOnly(r.Profile.Journal); err != nil {
		return err
	}
	s, err := store.Open(r.Profile.Journal)
	if err != nil {
		return err
	}
	defer s.Close()
	p, err := s.CheckSecurityGroupLink(r.OperationID)
	if err != nil {
		return err
	}
	if p.ScopeSHA256 != digest {
		return fmt.Errorf("native link worker original scope differs")
	}
	allowed := false
	for _, id := range r.Profile.PortVMIDs {
		if id == p.Request.VMID {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("native link worker VM not granted")
	}
	kernel, err := newKernel(r.Profile)
	if err != nil {
		return err
	}
	guard := func() error {
		current, err := s.CheckSecurityGroupLink(r.OperationID)
		if err != nil {
			return err
		}
		if current.Digest() != p.Digest() {
			return fmt.Errorf("native link worker plan changed")
		}
		return nil
	}
	policy, err := securitygroup.Compile(p.Policy.Policy)
	if err != nil {
		return err
	}
	var required *securitygroup.Plan
	if p.Request.Action == "connect" {
		required = &policy
	}
	err = kernel.WithInheritedPolicy(context.Background(), lock, required, guard, func(_ *os.File) error {
		node, err := open(r.Profile)
		if err != nil {
			return err
		}
		defer node.Close()
		current, err := node.Snapshot(context.Background(), p)
		if err != nil {
			return err
		}
		if current != p.Before {
			return fmt.Errorf("native link worker preimage changed")
		}
		fragment, err := node.Fragment(p)
		if err != nil {
			return err
		}
		if _, err = s.BeginSecurityGroupLinkRPC(r.OperationID); err != nil {
			return err
		}
		// Exactly one LIVE-only call. Error or process loss leaves no success
		// witness; even a later matching XML cannot release that unknown fence.
		if err = node.UpdateLive(fragment); err != nil {
			return err
		}
		if err = s.RecordSecurityGroupLinkSuccess(r.OperationID, p.Digest()); err != nil {
			return err
		}
		after, err := node.Snapshot(context.Background(), p)
		if err != nil {
			return err
		}
		if !after.Matches(p.Before, p.Request.DesiredDown()) {
			return fmt.Errorf("native link worker postcondition differs")
		}
		return guard()
	})
	if err != nil {
		_, _ = s.BlockSecurityGroupLink(r.OperationID)
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"version": 1, "operation_id": r.OperationID, "rpc_acknowledged": true, "plan_sha256": p.Digest()})
}

// StartSecurityGroupLinkWorker reuses the existing one-request inherited-FD
// process pattern. It deliberately never kills an in-flight native RPC on an
// HTTP timeout. The child retains the host mutex and persists its own success
// witness; a detached waiter reaps it. No second call is scheduled.
func StartSecurityGroupLinkWorker(ctx context.Context, executable string, r SecurityGroupLinkWorkerRequest, lock *os.File) error {
	if !filepath.IsAbs(executable) || filepath.Clean(executable) != executable || lock == nil {
		return fmt.Errorf("native link worker executable/lease missing")
	}
	return startSGLinkWorker(ctx, executable, nil, r, lock)
}
func startSGLinkWorkerFD(ctx context.Context, executable *os.File, r SecurityGroupLinkWorkerRequest, lock *os.File) error {
	if executable == nil || lock == nil {
		return fmt.Errorf("pinned self executable and lease required")
	}
	return startSGLinkWorker(ctx, "/proc/self/fd/5", executable, r, lock)
}
func startSGLinkWorker(ctx context.Context, path string, executable *os.File, r SecurityGroupLinkWorkerRequest, lock *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > 64<<10 {
		return fmt.Errorf("invalid native link request")
	}
	rd, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	defer rd.Close()
	cmd := exec.Command(path, SecurityGroupLinkWorkerArg)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "G6_LIBVIRT_LIVE=1"}
	cmd.ExtraFiles = []*os.File{rd, lock}
	if executable != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, executable)
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		wr.Close()
		return fmt.Errorf("native link worker could not start")
	}
	rd.Close()
	done := make(chan error, 1)
	go func() {
		_, writeErr := wr.Write(raw)
		wr.Close()
		waitErr := cmd.Wait()
		if writeErr != nil {
			done <- writeErr
		} else {
			done <- waitErr
		}
	}()
	select {
	case err = <-done:
		if err != nil {
			return fmt.Errorf("native link worker failed; reconcile original witness")
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("native link response deadline; original worker retains mutex, reconcile journal: %w", ctx.Err())
	}
}
