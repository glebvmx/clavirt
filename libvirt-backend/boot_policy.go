package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

// BootPolicyProfile authorizes only one regular-autostart transition. It grants
// no power, definition, network, file, or one-shot autostart mutation.
type BootPolicyProfile struct{ executor.BootPolicyBinding }

func (p BootPolicyProfile) Digest() string {
	p.ProfileSHA256 = ""
	raw, _ := json.Marshal(p)
	return archiveHash(raw)
}
func (p BootPolicyProfile) Validate() error {
	uuid, err := executor.ParseAllowHostMutateUUID(p.UUID)
	host, e := executor.ParseAllowHostMutateUUID(p.HostUUID)
	if err != nil || e != nil || uuid != p.UUID || host != p.HostUUID || uuid == "00000000-0000-0000-0000-000000000000" || host == "00000000-0000-0000-0000-000000000000" || p.VMID == "" || len(p.VMID) > 128 || p.Name == "" || len(p.Name) > 128 || !backupLocalName.MatchString(p.NodeID) || p.ExpectedVersion < 1 || !copyHash.MatchString(p.BeforeXMLSHA256) || p.BeforeAutostart == p.Autostart || (p.State != domain.VmActive && p.State != domain.VmStopped) || p.ProfileSHA256 != p.Digest() {
		return fmt.Errorf("invalid pinned boot policy profile")
	}
	return nil
}

type bootPolicyObservation struct {
	HostUUID, UUID, Name, XMLSHA256      string
	State                                domain.VmState
	Persistent, Autostart, AutostartOnce bool
}
type bootPolicyNode interface {
	Observe() (bootPolicyObservation, error)
	SetAutostart(bool) error
}
type configuredBootPolicy struct {
	profile BootPolicyProfile
	node    bootPolicyNode
}

func newConfiguredBootPolicy(p BootPolicyProfile, n bootPolicyNode) (executor.ConfiguredBootPolicy, error) {
	if p.Validate() != nil || n == nil {
		return nil, fmt.Errorf("boot policy profile/node invalid")
	}
	return &configuredBootPolicy{p, n}, nil
}
func (p *configuredBootPolicy) Binding() executor.BootPolicyBinding {
	return p.profile.BootPolicyBinding
}
func (p *configuredBootPolicy) observe() (bootPolicyObservation, error) {
	o, err := p.node.Observe()
	b := p.profile
	if err != nil {
		return o, err
	}
	if o.HostUUID != b.HostUUID || o.UUID != b.UUID || o.Name != b.Name || o.XMLSHA256 != b.BeforeXMLSHA256 || o.State != b.State || !o.Persistent || o.AutostartOnce {
		return o, fmt.Errorf("boot policy observed identity/state/definition/one-shot differs")
	}
	return o, nil
}
func (p *configuredBootPolicy) Preview(ctx context.Context) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := p.observe()
	if err != nil {
		return nil, err
	}
	after, err := p.observe()
	if err != nil || before != after || before.Autostart != p.profile.BeforeAutostart {
		return nil, fmt.Errorf("boot policy preview state unknown or changed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return map[string]any{"profile_sha256": p.profile.ProfileSHA256, "before_autostart": before.Autostart, "autostart": p.profile.Autostart, "autostart_once": false, "execution_granted": false}, nil
}
func (p *configuredBootPolicy) Run(ctx context.Context, operation string, resume bool, guard func() error) error {
	if operation == "" || guard == nil {
		return fmt.Errorf("boot policy journal/guard required")
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return guard()
	}
	if err := check(); err != nil {
		return err
	}
	before, err := p.observe()
	if err != nil {
		return err
	}
	if !resume && before.Autostart != p.profile.BeforeAutostart {
		return fmt.Errorf("boot policy initial state differs")
	}
	if before.Autostart != p.profile.Autostart {
		// Retry is only the original idempotent desired-state setter after the
		// executor has reclaimed the same payload/version/fence, never a new intent.
		if err := check(); err != nil {
			return err
		}
		again, err := p.observe()
		if err != nil || before != again {
			return fmt.Errorf("boot policy pre-effect observation drift")
		}
		if err := check(); err != nil {
			return err
		}
		if err := p.node.SetAutostart(p.profile.Autostart); err != nil {
			return err
		}
	}
	if err := check(); err != nil {
		return err
	}
	after, err := p.observe()
	if err != nil || after.Autostart != p.profile.Autostart {
		return fmt.Errorf("boot policy effect unknown")
	}
	verified, err := p.observe()
	if err != nil || verified != after {
		return fmt.Errorf("boot policy post-effect observation drift")
	}
	return check()
}
