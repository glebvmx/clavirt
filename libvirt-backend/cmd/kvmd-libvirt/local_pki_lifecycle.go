//go:build linux && libvirt

package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// Run independently of package upgrades. A certificate renewal that cannot
// reach a quiescent owner is retried without changing the active generation.
func runLocalPKILifecycle(ctx context.Context, root string, gate, shutdown *hostShutdownAdmission, lifecycle *sync.Mutex,
	operations func() ([]domain.Operation, error), stopGC, startGC, restart func()) {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		delay := 24 * time.Hour
		managed, due, caChange, err := currentLocalPKIStatus(root)
		if err != nil {
			log.Printf("project PKI status: %v", err)
			timer.Reset(5 * time.Minute)
			continue
		}
		if caChange {
			log.Printf("project PKI CA change required before certificate coverage expires")
			if managed {
				if err := prepareLocalRootRollover(root); err != nil {
					log.Printf("project PKI root rollover preparation failed: %v", err)
					delay = 5 * time.Minute
				}
			}
		}
		if due && !managed {
			out, err := prepareLocalExternalRenewal(root)
			if err != nil {
				log.Printf("project PKI external renewal preparation failed: %v", err)
			} else {
				log.Printf("project PKI external certificate renewal required; CSRs in %s", out)
			}
			delay = 5 * time.Minute
		}
		if managed && due {
			if tryLocalPKIRenewal(ctx, root, gate, shutdown, lifecycle, operations, stopGC, startGC) {
				restart()
				return
			}
			delay = 5 * time.Minute
		}
		timer.Reset(delay)
	}
}

func tryLocalPKIRenewal(ctx context.Context, root string, gate, shutdown *hostShutdownAdmission, lifecycle *sync.Mutex,
	operations func() ([]domain.Operation, error), stopGC, startGC func()) bool {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if ctx.Err() != nil || shutdown != nil && shutdown.isClosed() {
		return false
	}
	// Drain existing mutation requests rather than interrupting VM work.
	if err := gate.drain(ctx); err != nil {
		return false
	}
	published := false
	defer func() {
		if !published && ctx.Err() == nil {
			if err := gate.open(ctx); err != nil {
				log.Printf("project PKI admission: %v", err)
			}
			startGC()
		}
	}()
	stopGC()
	if shutdown != nil && shutdown.isClosed() {
		return false
	}
	pending, err := operations()
	if err != nil || len(pending) != 0 {
		log.Printf("project PKI renewal deferred while journal is not quiescent")
		return false
	}
	changed, err := renewOwnedLocalPKI(root)
	if err != nil {
		log.Printf("project PKI renewal failed: %v", err)
		if !changed {
			return false
		}
	}
	published = changed
	return changed
}
