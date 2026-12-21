// Package provisioner is disposable create/replace (ADR-007: no Ansible lifecycle).
package provisioner

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Spec for disposable guests. GenerationID selects immutable OS/seed paths.
type Spec struct {
	Name                 string
	GuestHostname        string // optional cloud-init hostname
	IP                   string
	MAC                  string
	ImageDigest          string
	ConfigHash           string
	GenerationID         string // required — immutable path key
	CreateUUID           string // optional server-journaled UUID for closed subnet create
	ExpectUUID           string // replace: required ownership pin; create: must be empty
	PreviousGenerationID string // replace: prior OS artifacts must be preserved
	DiskGB               int
	MemoryMB             int
	VCPUs                int
	SSHAuthorizedKeys    []string
	DataDiskGB           int
	DataDiskName         string
	NetworkName          string
	StartStopped         bool
	NetworkLinkDown      bool
	IPv4PrefixBits       int
	Gateway              string
	DNSServers           []string
}

// ValidateDNSServers accepts a small ordered set of canonical unicast IPv4 addresses.
func ValidateDNSServers(servers []string) error {
	if len(servers) > 4 {
		return fmt.Errorf("at most four DNS servers are supported")
	}
	seen := make(map[string]bool, len(servers))
	for _, server := range servers {
		address, err := netip.ParseAddr(server)
		if err != nil || !address.Is4() || !address.IsGlobalUnicast() || address.String() != server || seen[server] {
			return fmt.Errorf("DNS servers must be distinct canonical unicast IPv4 addresses")
		}
		seen[server] = true
	}
	return nil
}

// Result is the durable host-effect outcome.
type Result struct {
	Name    string
	OK      bool
	Details map[string]any
}

// Disposable is create/replace for accepted-platform disposable VMs.
type Disposable interface {
	Create(spec Spec) (Result, error)
	ReplaceGeneration(spec Spec) (Result, error)
	// InspectReplaceHardware reads live XML. No host mutate.
	// Zero Hardware with nil error means no live XML (journal fallback).
	InspectReplaceHardware(name string) (Hardware, error)
	// InspectDomainXML returns live domain XML. Empty/missing is uncertainty.
	InspectDomainXML(name string) (string, error)
	// AssertOverlaySize refuses disk_gb smaller than the CAS base virtual size.
	// RO: no overlay write, Stop, or Destroy.
	AssertOverlaySize(imageDigest string, diskGB int) error
}

// Fake records specs; optional FailOn = create|replace.
type Fake struct {
	mu         sync.Mutex
	Created    []Spec
	Replaced   []Spec
	FailOn     string
	InspectXML string
	InspectErr error
	SizeErr    error
	byName     map[string]string
	UUIDSeq    int
}

func (f *Fake) uuidFor(name string) string {
	if f.byName == nil {
		f.byName = map[string]string{}
	}
	if u, ok := f.byName[name]; ok {
		return u
	}
	f.UUIDSeq++
	u := fmt.Sprintf("00000000-0000-4000-8000-%012d", f.UUIDSeq)
	f.byName[name] = u
	return u
}

func (f *Fake) Create(spec Spec) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.FailOn == "create" {
		return Result{}, &policy.Error{
			Code: domain.CodeUnknownState, Message: "fake provision create failed",
			Details: map[string]any{"name": spec.Name},
		}
	}
	f.Created = append(f.Created, spec)
	u := spec.CreateUUID
	if u == "" {
		u = f.uuidFor(spec.Name)
	} else {
		if f.byName == nil {
			f.byName = map[string]string{}
		}
		f.byName[spec.Name] = u
	}
	return Result{Name: spec.Name, OK: true, Details: map[string]any{"uuid": u, "fake": true}}, nil
}

func (f *Fake) ReplaceGeneration(spec Spec) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.FailOn == "replace" {
		return Result{}, &policy.Error{
			Code: domain.CodeUnknownState, Message: "fake provision replace failed",
			Details: map[string]any{"name": spec.Name},
		}
	}
	f.Replaced = append(f.Replaced, spec)
	u := f.uuidFor(spec.Name)
	return Result{
		Name: spec.Name, OK: true,
		Details: map[string]any{"uuid": u, "fake": true, "rewrite": true},
	}, nil
}

func (f *Fake) InspectReplaceHardware(name string) (Hardware, error) {
	f.mu.Lock()
	err := f.InspectErr
	raw := f.InspectXML
	f.mu.Unlock()
	_ = name
	if err != nil {
		return Hardware{}, err
	}
	if strings.TrimSpace(raw) == "" {
		return Hardware{}, nil
	}
	return ParseDomainHardware(raw)
}

func (f *Fake) InspectDomainXML(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = name
	if f.InspectErr != nil {
		return "", f.InspectErr
	}
	return f.InspectXML, nil
}

func (f *Fake) AssertOverlaySize(imageDigest string, diskGB int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = imageDigest
	_ = diskGB
	return f.SizeErr
}
