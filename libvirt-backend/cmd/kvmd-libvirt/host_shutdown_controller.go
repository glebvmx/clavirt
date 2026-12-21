//go:build linux && libvirt

package main

import (
	"context"
	"fmt"

	"github.com/glebvmx/clavirt/internal/store"
)

type hostShutdownExecutor interface {
	PrepareHostShutdown(context.Context, string, string, ...map[string][]string) (store.HostShutdownCheckpoint, error)
	StopHostShutdown(context.Context, string) error
	AbandonUntouchedHostShutdown(context.Context, string) error
	ReconcileHostShutdown(context.Context, string) error
	StartHostShutdown(context.Context, string) error
}

// The controller is owned by the existing daemon and shares its request gate,
// journal and GC lifecycle. It has no independent writer or persistent queue.
type hostShutdownController struct {
	executor      hostShutdownExecutor
	admission     *hostShutdownAdmission
	bootID        string
	hostUUID      string
	dependencies  map[string][]string
	restore       func(context.Context) error
	stopGC        func()
	startGC       func()
	shutdownState func(context.Context) (string, error)
}

func (c *hostShutdownController) shutdown(ctx context.Context) error {
	if err := c.admission.drain(ctx); err != nil {
		return err
	}
	c.stopGC()
	if _, err := c.executor.PrepareHostShutdown(ctx, c.bootID, c.hostUUID, c.dependencies); err != nil {
		return fmt.Errorf("host shutdown checkpoint: %w", err)
	}
	if err := c.executor.StopHostShutdown(ctx, c.bootID); err != nil {
		return fmt.Errorf("host shutdown stop: %w", err)
	}
	return nil
}

// closeAfterShutdown keeps the owner and its journal lock alive when a stop
// cannot be confirmed. The systemd stop helper continues waiting for it.
func (c *hostShutdownController) closeAfterShutdown(ctx context.Context, closeListeners func()) error {
	if err := c.shutdown(ctx); err != nil {
		return err
	}
	closeListeners()
	return nil
}

func (c *hostShutdownController) abandonUntouched(ctx context.Context) error {
	if c.shutdownState == nil {
		return fmt.Errorf("logind shutdown state unavailable")
	}
	state, err := c.shutdownState(ctx)
	if err != nil || state != "b false" {
		return fmt.Errorf("cannot abandon shutdown while logind state is %q: %v", state, err)
	}
	if err := c.executor.AbandonUntouchedHostShutdown(ctx, c.bootID); err != nil {
		return err
	}
	if err := c.admission.open(ctx); err != nil {
		return err
	}
	c.startGC()
	return nil
}

func (c *hostShutdownController) recover(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.executor.ReconcileHostShutdown(ctx, c.bootID); err != nil {
		return fmt.Errorf("host shutdown cold reconciliation: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.restore(ctx); err != nil {
		return fmt.Errorf("host shutdown subnet recovery: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.executor.StartHostShutdown(ctx, c.bootID); err != nil {
		return fmt.Errorf("host shutdown start: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.admission.open(ctx); err != nil {
		return err
	}
	c.startGC()
	return nil
}
