//go:build linux

package securitygroup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
)

func rebindKernelViews(before, desired Plan) (KernelView, KernelView, error) {
	b, err := ExpectedKernelView(before)
	if err != nil {
		return b, KernelView{}, err
	}
	d, err := ExpectedKernelView(desired)
	if err != nil {
		return b, d, err
	}
	if len(before.Policy.Ports) != 1 || len(desired.Policy.Ports) != 1 || before.Policy.Ports[0].Device == desired.Policy.Ports[0].Device {
		return b, d, fmt.Errorf("sole replacement port required")
	}
	for _, g := range before.Policy.Groups {
		if len(g.Ingress) != 0 || len(g.Egress) != 0 {
			return b, d, fmt.Errorf("rebind old policy must be default deny")
		}
	}
	canonical, _ := Compile(before.Policy)
	canonical.Policy.Ports[0].Device = desired.Policy.Ports[0].Device
	if !reflect.DeepEqual(canonical.Policy, desired.Policy) {
		return b, d, fmt.Errorf("rebind logical policy changed")
	}
	for _, c := range b.Chains {
		c.Device = ""
	}
	return b, d, nil
}

func (k *Kernel) inspectRebind(ctx context.Context, fd *os.File, before, desired KernelView) (KernelObservation, error) {
	out := KernelObservation{State: "unknown", Namespace: k.namespace}
	raw, absent, err := k.transport.Snapshot(ctx, fd)
	if err != nil {
		return out, err
	}
	if absent {
		out.Absent = true
		return out, fmt.Errorf("rebind original table missing")
	}
	v, err := parseKernelView(raw, true, Table)
	if err != nil {
		return out, err
	}
	sum := sha256.Sum256(canonicalJSON(v))
	out.ViewSHA256 = hex.EncodeToString(sum[:])
	if sameKernelView(v, desired) {
		out.State = "desired"
	} else if sameKernelView(v, before) {
		out.State = "before"
	}
	return out, nil
}

// Rebind uses the existing namespace lease and inherited nft FD. Its caller
// proves the old TAP absent and the new native port closed on EVERY guard.
// Apply crosses one durable CAS; complete/abort only observe the original plan.
// The journal callback commits while the same lease is still held.
func (k *Kernel) Rebind(ctx context.Context, before, desired Plan, mode string, guard, dispatch func() error, commit func(KernelObservation) error) error {
	if guard == nil || commit == nil || (mode == "" && dispatch == nil) || (mode != "" && mode != "complete" && mode != "abort") {
		return fmt.Errorf("explicit rebind authority/mode/callbacks required")
	}
	b, d, err := rebindKernelViews(before, desired)
	if err != nil {
		return err
	}
	fd, err := k.lock()
	if err != nil {
		return err
	}
	defer fd.Close()
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return guard()
	}
	if err = check(); err != nil {
		return err
	}
	obs, err := k.inspectRebind(ctx, fd, b, d)
	if err != nil {
		return err
	}
	if mode == "" {
		if obs.State != "before" {
			return fmt.Errorf("exact detached old table required before rebind")
		}
		if err = check(); err != nil {
			return err
		}
		if err = dispatch(); err != nil {
			return err
		}
		if err = k.transport.Apply(ctx, fd, desired.NFT); err != nil {
			return fmt.Errorf("rebind outcome unknown after dispatch: %w", err)
		}
		if err = check(); err != nil {
			return err
		}
		obs, err = k.inspectRebind(ctx, fd, b, d)
		if err != nil {
			return err
		}
	}
	want := "desired"
	if mode == "abort" {
		want = "before"
	}
	if obs.State != want {
		return fmt.Errorf("exact original rebind resolution not observed")
	}
	if err = check(); err != nil {
		return err
	}
	return commit(obs)
}
