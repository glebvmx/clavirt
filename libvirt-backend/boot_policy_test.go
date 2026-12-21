package libvirtbackend

import (
	"context"
	"errors"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"strings"
	"testing"
)

type bootNodeFake struct {
	o                     bootPolicyObservation
	writes, reads         int
	setterErr, observeErr error
	hook                  func(*bootNodeFake)
}

func (n *bootNodeFake) Observe() (bootPolicyObservation, error) {
	n.reads++
	if n.hook != nil {
		n.hook(n)
	}
	return n.o, n.observeErr
}
func (n *bootNodeFake) SetAutostart(v bool) error { n.writes++; n.o.Autostart = v; return n.setterErr }
func bootPolicyFixture() (BootPolicyProfile, *bootNodeFake) {
	p := BootPolicyProfile{executor.BootPolicyBinding{VMID: "11111111-2222-3333-4444-555555555555", UUID: "11111111-2222-3333-4444-555555555555", Name: "demo", NodeID: "owner", HostUUID: "aaaaaaaa-1111-2222-3333-444444444444", ExpectedVersion: 4, BeforeXMLSHA256: strings.Repeat("b", 64), State: domain.VmActive, BeforeAutostart: true, Autostart: false}}
	p.ProfileSHA256 = p.Digest()
	return p, &bootNodeFake{o: bootPolicyObservation{HostUUID: p.HostUUID, UUID: p.UUID, Name: p.Name, XMLSHA256: p.BeforeXMLSHA256, State: p.State, Persistent: true, Autostart: true}}
}
func TestBootPolicyNativeProviderDesiredStateRecovery(t *testing.T) {
	p, n := bootPolicyFixture()
	provider, err := newConfiguredBootPolicy(p, n)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = provider.Preview(context.Background()); err != nil || n.writes != 0 {
		t.Fatal(err)
	}
	n.setterErr = errors.New("reply lost after setter")
	guard := func() error { return nil }
	if err = provider.Run(context.Background(), "original", false, guard); err == nil || n.writes != 1 || n.o.Autostart {
		t.Fatal(err)
	}
	n.setterErr = nil
	if err = provider.Run(context.Background(), "original", false, guard); err == nil || n.writes != 1 {
		t.Fatal("new apply accepted observed after-state", err)
	}
	if err = provider.Run(context.Background(), "original", true, guard); err != nil || n.writes != 1 {
		t.Fatal("resume repeated successful setter", err, n.writes)
	}
	// Lost request before setter: same original intent may idempotently apply.
	n.o.Autostart = true
	if err = provider.Run(context.Background(), "original", true, guard); err != nil || n.writes != 2 {
		t.Fatal(err, n.writes)
	}
}
func TestBootPolicyProviderRefusesDriftAndUnknown(t *testing.T) {
	for _, mode := range []string{"host", "uuid", "name", "xml", "state", "transient", "once", "unknown", "guard", "after-once", "after-xml", "context", "profile"} {
		t.Run(mode, func(t *testing.T) {
			p, n := bootPolicyFixture()
			guard := func() error { return nil }
			post := false
			switch mode {
			case "host":
				n.o.HostUUID = "foreign"
			case "uuid":
				n.o.UUID = "foreign"
			case "name":
				n.o.Name = "foreign"
			case "xml":
				n.o.XMLSHA256 = strings.Repeat("c", 64)
			case "state":
				n.o.State = domain.VmStopped
			case "transient":
				n.o.Persistent = false
			case "once":
				n.o.AutostartOnce = true
			case "unknown":
				n.observeErr = errors.New("metadata unavailable")
			case "guard":
				guard = func() error { return errors.New("fence lost") }
			case "after-once":
				post = true
				n.hook = func(n *bootNodeFake) {
					if n.writes > 0 {
						n.o.AutostartOnce = true
					}
				}
			case "after-xml":
				post = true
				n.hook = func(n *bootNodeFake) {
					if n.writes > 0 {
						n.o.XMLSHA256 = strings.Repeat("c", 64)
					}
				}
			case "profile":
				p.ExpectedVersion++
			}
			provider, err := newConfiguredBootPolicy(p, n)
			if mode == "profile" {
				if err == nil {
					t.Fatal("profile forgery")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "context" {
				cancel()
			}
			if err = provider.Run(ctx, "original", false, guard); err == nil {
				t.Fatal("unsafe setter completed")
			}
			want := 0
			if post {
				want = 1
			}
			if n.writes != want {
				t.Fatal("unsafe write count", n.writes)
			}
		})
	}
}

func TestBootPolicyBothDirectionsPreserveVMState(t *testing.T) {
	for _, state := range []domain.VmState{domain.VmActive, domain.VmStopped} {
		for _, desired := range []bool{false, true} {
			p, n := bootPolicyFixture()
			p.State = state
			p.BeforeAutostart = !desired
			p.Autostart = desired
			p.ProfileSHA256 = p.Digest()
			n.o.State = state
			n.o.Autostart = !desired
			provider, err := newConfiguredBootPolicy(p, n)
			if err != nil {
				t.Fatal(err)
			}
			before := n.o
			if err = provider.Run(context.Background(), "original", false, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			if n.writes != 1 || n.o.Autostart != desired || n.o.AutostartOnce || n.o.State != before.State || n.o.XMLSHA256 != before.XMLSHA256 {
				t.Fatal("boot policy changed more than regular flag", n.o)
			}
		}
	}
}

// Consume the task controller's Python-produced profiles, not a second hash
// implementation: its JSON must be accepted by the actual Go provider.
