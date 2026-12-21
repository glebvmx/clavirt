package host

import (
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// LookupResult is the outcome of a domain lookup.
// Present=false with err=nil means VIR_ERR_NO_DOMAIN only (the sole "absent" signal).
// Any other libvirt failure must return err != nil and must NOT be treated as absent.
type LookupResult struct {
	Present bool
	Name    string
	UUID    string
	State   string // running | shutoff | paused | other | starting | stopping
}

// MutateHandle is a verified domain identity for power mutations.
// Backends must re-validate UUID (and prefer the same libvirt domain object) at the
// mutation boundary so a name reuse/TOCTOU cannot affect a foreign domain.
type MutateHandle struct {
	Name string
	UUID string
	// Token is backend-private (generation / object id). Empty for simple stubs.
	Token string
}

// DomainBackend is the libvirt surface used by Adapter.
// Mutations take MutateHandle (UUID-bound), never bare name alone.
type DomainBackend interface {
	Lookup(name string) (LookupResult, error)
	LookupByUUID(uuid string) (LookupResult, error)
	// OpenMutate verifies name currently maps to expectUUID and returns a handle.
	OpenMutate(name, expectUUID string) (MutateHandle, error)
	Create(h MutateHandle) error
	Shutdown(h MutateHandle) error
	Destroy(h MutateHandle) error
	// Undefine removes domain config without NVRAM erase; disks kept.
	Undefine(h MutateHandle) error
	// UndefineEraseNVRAM removes domain config and NVRAM store (GC preflight only).
	UndefineEraseNVRAM(h MutateHandle) error
	// GetXMLDesc returns inactive/persistent domain XML for cold-migrate plan discovery
	// (VIR_DOMAIN_XML_INACTIVE equivalent). Must not return live runtime XML for a running domain.
	// Absent domain → CodeNotFound (same honesty as Lookup NO_DOMAIN).
	GetXMLDesc(name string) (string, error)
}

// ErrNoDomain is returned by backends only when mapping VIR_ERR_NO_DOMAIN.
var ErrNoDomain = &policy.Error{
	Code:    domain.CodeNotFound,
	Message: "VIR_ERR_NO_DOMAIN",
}

func requireExpectUUID(expectUUID string) error {
	if expectUUID == "" {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "expected uuid required before host mutate",
		}
	}
	return nil
}

func checkOwnership(gotUUID, expectUUID string) error {
	if err := requireExpectUUID(expectUUID); err != nil {
		return err
	}
	if gotUUID == "" {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "domain uuid missing",
			Details: map[string]any{"expect": expectUUID},
		}
	}
	if gotUUID != expectUUID {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "uuid mismatch",
			Details: map[string]any{"expect": expectUUID, "actual": gotUUID},
		}
	}
	return nil
}

func handleMismatch(h MutateHandle, actualUUID, actualName string) error {
	return &policy.Error{
		Code:    domain.CodeOwnership,
		Message: "mutate handle no longer matches domain (TOCTOU/name reuse)",
		Details: map[string]any{
			"handle_uuid": h.UUID,
			"handle_name": h.Name,
			"actual_uuid": actualUUID,
			"actual_name": actualName,
		},
	}
}
