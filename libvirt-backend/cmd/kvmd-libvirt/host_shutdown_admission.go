//go:build linux && libvirt

package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// hostShutdownAdmission shares one drain barrier across the local and VPC
// listeners. Existing mutation handlers finish before the checkpoint is read.
type hostShutdownAdmission struct {
	reason   string
	mu       sync.Mutex
	closed   bool
	stopping bool
	active   int
	drained  chan struct{}
}

func (a *hostShutdownAdmission) open(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.active != 0 {
		return fmt.Errorf("cannot reopen host shutdown admission while mutations are active")
	}
	if a.stopping {
		return fmt.Errorf("cannot reopen host shutdown admission while stopping")
	}
	a.closed = false
	a.drained = nil
	return nil
}

func (a *hostShutdownAdmission) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

func (a *hostShutdownAdmission) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		lookup := r.Method == http.MethodPost && (r.URL.Path == "/v1/operations/lookup" ||
			len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "project-networks" && parts[3] != "" && parts[4] == "lookup")
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || lookup {
			next.ServeHTTP(w, r)
			return
		}
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			reason := a.reason
			if reason == "" {
				reason = "host shutdown in progress"
			}
			http.Error(w, reason, http.StatusServiceUnavailable)
			return
		}
		a.active++
		a.mu.Unlock()
		defer func() {
			a.mu.Lock()
			a.active--
			if a.closed && a.active == 0 {
				close(a.drained)
			}
			a.mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}

func (a *hostShutdownAdmission) beginDrain() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.beginDrainLocked()
}

func (a *hostShutdownAdmission) beginStop() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopping = true
	return a.beginDrainLocked()
}

func (a *hostShutdownAdmission) beginDrainLocked() <-chan struct{} {
	if !a.closed {
		a.closed = true
		a.drained = make(chan struct{})
		if a.active == 0 {
			close(a.drained)
		}
	}
	drained := a.drained
	return drained
}

func (a *hostShutdownAdmission) drain(ctx context.Context) error {
	drained := a.beginDrain()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
