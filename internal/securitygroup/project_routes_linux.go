//go:build linux

package securitygroup

import (
	"context"
	"fmt"
	"os"
	"strings"
)

const projectRouteTable = "clavirt_vpc"

type ProjectDataplane struct {
	Routes string
	Ports  *Plan
}

type ProjectDataplaneObservation struct {
	routes string
	ports  *KernelView
}

// ProjectRouteLease shares I03's namespace mutex and pinned nft transport.
// Every command is bounded and inherits the mutex descriptor.
type ProjectRouteLease struct {
	lock       *os.File
	transport  *nativeKernelTransport
	routeTable string
	portTable  string
}

func (k *Kernel) LockProjectRoutes() (*ProjectRouteLease, error) {
	if k == nil {
		return nil, fmt.Errorf("project route kernel runtime missing")
	}
	transport, ok := k.transport.(*nativeKernelTransport)
	if !ok {
		return nil, fmt.Errorf("project route kernel transport is not native")
	}
	lock, err := k.lock()
	if err != nil {
		return nil, err
	}
	routeTable := k.ProjectRouteTable()
	portTable := Table + strings.TrimPrefix(routeTable, projectRouteTable)
	return &ProjectRouteLease{lock: lock, transport: transport, routeTable: routeTable, portTable: portTable}, nil
}

func (l *ProjectRouteLease) Close() error { return l.lock.Close() }

// Snapshot returns the complete owned table. Empty means verified absent.
func (l *ProjectRouteLease) Snapshot(ctx context.Context) (string, error) {
	list, err := l.transport.run(ctx, l.lock, "", "-j", "list", "tables")
	if err != nil {
		return "", err
	}
	found, err := namedKernelTablePresent(list, "inet", l.routeTable)
	if err != nil || !found {
		return "", err
	}
	raw, err := l.transport.run(ctx, l.lock, "", "-s", "-n", "-y", "list", "table", "inet", l.routeTable)
	return string(raw), err
}

func MatchProjectRouteTable(observed, expected string) bool {
	// nft normalizes indentation and empty chain formatting. The compiler
	// emits numeric protocols/priorities and canonical ranges for this view.
	return strings.Join(strings.Fields(observed), " ") == strings.Join(strings.Fields(expected), " ")
}

func (l *ProjectRouteLease) Observe(ctx context.Context) (ProjectDataplaneObservation, error) {
	return l.observe(ctx, false)
}

func (l *ProjectRouteLease) observe(ctx context.Context, detached bool) (ProjectDataplaneObservation, error) {
	var result ProjectDataplaneObservation
	routes, err := l.Snapshot(ctx)
	if err != nil {
		return result, err
	}
	raw, absent, err := l.transport.snapshotTable(ctx, l.lock, l.portTable)
	if err != nil {
		return result, err
	}
	result.routes = routes
	if !absent {
		view, err := parseKernelView(raw, detached, l.portTable)
		if err != nil {
			return result, err
		}
		result.ports = &view
	}
	return result, nil
}

func (o ProjectDataplaneObservation) Matches(p ProjectDataplane) (bool, error) {
	if !MatchProjectRouteTable(o.routes, p.Routes) || (o.ports == nil) != (p.Ports == nil) {
		return false, nil
	}
	if p.Ports == nil {
		return true, nil
	}
	expected, err := ExpectedKernelView(*p.Ports)
	return err == nil && sameKernelView(*o.ports, expected), err
}

func expectedDetachedProjectView(before *Plan, device string) (KernelView, error) {
	if before == nil || device == "" {
		return KernelView{}, fmt.Errorf("detached project TAP and original policy required")
	}
	expected, err := ExpectedKernelView(*before)
	if err != nil {
		return KernelView{}, err
	}
	count := 0
	for _, chain := range expected.Chains {
		if chain.Device == device {
			chain.Device = ""
			count++
		}
	}
	if count != 2 {
		return KernelView{}, fmt.Errorf("detached device must own exactly two hooks")
	}
	return expected, nil
}

func matchesDetachedProjectView(observed, expected KernelView) bool {
	if sameKernelView(observed, expected) {
		return true
	}
	// Some kernels remove the two hooked chains when a device disappears.
	remaining := KernelView{Comment: expected.Comment, Chains: make(map[string]*KernelChain, len(expected.Chains))}
	for name, chain := range expected.Chains {
		if chain.Device != "" {
			remaining.Chains[name] = chain
		}
	}
	return sameKernelView(observed, remaining)
}

// VerifyDetachedProjectPort compares the exact old policy after the kernel
// detached one known TAP. Every other chain and the route table must match.
func (l *ProjectRouteLease) VerifyDetachedProjectPort(ctx context.Context, before ProjectDataplane, device string) error {
	expected, err := expectedDetachedProjectView(before.Ports, device)
	if err != nil {
		return err
	}
	observed, err := l.observe(ctx, true)
	if err != nil {
		return err
	}
	if observed.ports == nil || !matchesDetachedProjectView(*observed.ports, expected) || !MatchProjectRouteTable(observed.routes, before.Routes) {
		return fmt.Errorf("exact original detached project firewall is unconfirmed")
	}
	return nil
}

// Replace writes both complete, owned views in a single nft transaction. No
// intermediate policy can admit packets across the two enforcement points.
func (l *ProjectRouteLease) Replace(ctx context.Context, before, desired ProjectDataplane) error {
	return l.replace(ctx, before, desired, "")
}

func (l *ProjectRouteLease) ReplaceDetachedProjectPort(ctx context.Context, before, desired ProjectDataplane, device string) error {
	if device == "" {
		return fmt.Errorf("detached project device required")
	}
	return l.replace(ctx, before, desired, device)
}

func (l *ProjectRouteLease) replace(ctx context.Context, before, desired ProjectDataplane, detached string) error {
	for _, current := range []ProjectDataplane{before, desired} {
		if current.Routes != "" && (!strings.HasPrefix(current.Routes, "table inet "+l.routeTable+" {") || !strings.HasSuffix(current.Routes, "}\n")) {
			return fmt.Errorf("project route table envelope differs")
		}
		if current.Ports != nil {
			if _, err := ExpectedKernelView(*current.Ports); err != nil {
				return err
			}
		}
	}
	if detached != "" {
		if err := l.VerifyDetachedProjectPort(ctx, before, detached); err != nil {
			return err
		}
	} else {
		observed, err := l.Observe(ctx)
		if err != nil {
			return err
		}
		if matches, err := observed.Matches(before); err != nil || !matches {
			return fmt.Errorf("project firewall preimage has diverged: %v", err)
		}
	}
	var transaction strings.Builder
	if !MatchProjectRouteTable(before.Routes, desired.Routes) {
		if before.Routes != "" {
			transaction.WriteString("delete table inet " + l.routeTable + "\n")
		}
		transaction.WriteString(desired.Routes)
	}
	switch {
	case desired.Ports != nil && (before.Ports == nil || before.Ports.SHA256 != desired.Ports.SHA256):
		nft, _, err := buildKernelView(desired.Ports.Policy, desired.Ports.SHA256, l.portTable)
		if err != nil {
			return err
		}
		transaction.WriteString(nft)
	case before.Ports != nil && desired.Ports == nil:
		transaction.WriteString("delete table netdev " + l.portTable + "\n")
	}
	if transaction.Len() == 0 {
		return nil
	}
	if err := l.transport.Apply(ctx, l.lock, transaction.String()); err != nil {
		return err
	}
	observed, err := l.Observe(ctx)
	if err != nil {
		return err
	}
	if matches, err := observed.Matches(desired); err != nil || !matches {
		return fmt.Errorf("project firewall postimage has diverged: %v", err)
	}
	return nil
}
