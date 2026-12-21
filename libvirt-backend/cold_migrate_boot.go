package libvirtbackend

import (
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
)

// AutostartOnce is independent of regular autostart, introduced in libvirt 11.2.
// Only a known older daemon can establish that this flag does not exist. An
// unsupported client/ACL on a newer server is unknown, never false.
func readMigrationBootFlags(version func() (uint32, error), regular, once func() (bool, error)) (bool, bool, error) {
	v, err := version()
	if err != nil || v == 0 {
		return false, false, migrationBootUnknown("migration boot metadata version unknown")
	}
	auto, err := regular()
	if err != nil {
		return false, false, migrationBootUnknown("migration autostart metadata unknown")
	}
	if v < 11002000 {
		return auto, false, nil
	}
	one, err := once()
	if err != nil {
		return false, false, migrationBootUnknown("migration one-shot boot metadata unknown")
	}
	return auto, one, nil
}

func migrationBootUnknown(message string) error {
	return &policy.Error{Code: domain.CodeUnknownState, Message: message}
}

func validateMigrationSourceBoot(uuid string, s host.LookupResult, persistent, auto, once bool) error {
	if uuid == "" || !s.Present || s.UUID != uuid || s.Name == "" || s.State != "shutoff" || !persistent || auto || once {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "migration requires persistent shutoff source with automatic boot disabled"}
	}
	return nil
}
