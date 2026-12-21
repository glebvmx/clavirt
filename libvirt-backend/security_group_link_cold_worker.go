//go:build linux

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

type sgLinkColdNative interface {
	Snapshot(context.Context, store.SecurityGroupLinkPlan) (securitygroup.LinkSnapshot, error)
	Stop(store.SecurityGroupLinkColdPlan) error
	ColdSnapshot(context.Context, store.SecurityGroupLinkPlan) (securitygroup.LinkColdObservation, error)
	Close() error
}
type sgLinkColdFactory func(securitygroup.ServerProfile, securitygroup.LinkColdProfile) (sgLinkColdNative, error)

func serveSGLinkColdWorker(r SecurityGroupLinkWorkerRequest, lock *os.File, out io.Writer, open sgLinkColdFactory, newKernel func(securitygroup.ServerProfile) (sgLinkLease, error)) error {
	if r.Cold == nil || r.Cold.Validate() != nil || r.OperationID != r.Cold.OperationID || lock == nil || open == nil {
		return fmt.Errorf("explicit cold worker authority required")
	}
	scope, err := r.Profile.Digest()
	if err != nil || r.Profile.Schema != 2 || scope != r.Cold.OriginalScopeSHA256 {
		return fmt.Errorf("original cold worker scope differs")
	}
	if err = fssecure.RequireOwnerOnly(r.Profile.Journal); err != nil {
		return err
	}
	s, err := store.Open(r.Profile.Journal)
	if err != nil {
		return err
	}
	defer s.Close()
	p, err := s.CheckSecurityGroupLinkCold(r.OperationID)
	if err != nil {
		return err
	}
	if p.Grant != *r.Cold {
		return fmt.Errorf("cold worker grant differs")
	}
	guard := func() error {
		current, err := s.CheckSecurityGroupLinkCold(r.OperationID)
		if err != nil {
			return err
		}
		if current.Digest() != p.Digest() {
			return fmt.Errorf("cold worker subplan changed")
		}
		return nil
	}
	kernel, err := newKernel(r.Profile)
	if err != nil {
		return err
	}
	policy, err := securitygroup.Compile(p.Original.Policy.Policy)
	if err != nil {
		return err
	}
	// The inherited FD outlives parent timeout/death. Only the pre-stop check
	// asserts a live TAP; no attempt is made to recreate it after Destroy.
	err = kernel.WithInheritedPolicy(context.Background(), lock, nil, guard, func(fd *os.File) error {
		if err := kernel.WithInheritedPolicy(context.Background(), fd, &policy, guard, func(*os.File) error { return nil }); err != nil {
			return err
		}
		node, err := open(r.Profile, *r.Cold)
		if err != nil {
			return err
		}
		defer node.Close()
		before, err := node.Snapshot(context.Background(), p.Original)
		if err != nil {
			return err
		}
		if before != p.Before {
			return fmt.Errorf("cold worker exact preimage changed")
		}
		if _, err = s.BeginSecurityGroupLinkColdStop(r.OperationID); err != nil {
			return err
		}
		// Exactly one closing-only synchronous call, never a connect retry.
		if err = node.Stop(p); err != nil {
			return err
		}
		if err = s.RecordSecurityGroupLinkColdStop(r.OperationID, p.Digest()); err != nil {
			return err
		}
		proof, err := node.ColdSnapshot(context.Background(), p.Original)
		if err != nil {
			return err
		}
		if !p.Matches(proof) {
			return fmt.Errorf("cold worker postcondition differs")
		}
		return guard()
	})
	if err != nil {
		_, _ = s.BlockSecurityGroupLink(r.OperationID)
		return err
	}
	return json.NewEncoder(out).Encode(map[string]string{"operation_id": r.OperationID, "stage": store.SGLinkColdAcknowledged})
}
