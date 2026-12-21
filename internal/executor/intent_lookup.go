package executor

import (
	"encoding/json"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

// LookupCreateIntent only reads the original journal intent. It uses the same
// normalization/fingerprint as CreateVM; it never admits, resumes or retries it.
func (e *Executor) LookupCreateIntent(spec CreateSpec) (domain.Operation, error) {
	if err := normalizeCreateSeed(&spec); err != nil {
		return domain.Operation{}, err
	}
	payload, err := createIntentPayload(spec)
	if err != nil {
		return domain.Operation{}, err
	}
	return e.lookupIntent(domain.OpCreate, "", spec.ClientToken, payload)
}

// normalizeCreateSeed distinguishes explicit project-only input from legacy
// bare intents and preserves the immutable identity used for create retries.
func normalizeCreateSeed(spec *CreateSpec) error {
	if spec.SSHAuthorizedKeys == nil {
		return nil
	}
	if len(spec.SSHAuthorizedKeys) > 0 {
		if err := provisioner.ValidateSSHKeys(spec.SSHAuthorizedKeys); err != nil {
			return err
		}
	}
	digest, err := provisioner.ImageDigest(spec.ImageDigest)
	if err == nil {
		spec.ImageDigest = digest
	}
	return err
}

// LookupPowerIntent does not inspect/mutate the host or clear any fence.
func (e *Executor) LookupPowerIntent(kind domain.OpType, vmID string, version int, token string, contract ...string) (domain.Operation, error) {
	if kind != domain.OpStart && kind != domain.OpStop && kind != domain.OpQuarantine && kind != domain.OpRetire && kind != domain.OpRestore {
		return domain.Operation{}, &policy.Error{Code: domain.CodeUsage, Message: "unsupported lookup intent"}
	}
	payload, err := retirementIntentPayload(version, contract)
	if err != nil {
		return domain.Operation{}, err
	}
	return e.lookupIntent(kind, vmID, token, payload)
}

func retirementIntentPayload(version int, contract []string) (string, error) {
	if len(contract) == 0 {
		return powerIntentPayload(version)
	}
	if len(contract) != 1 || contract[0] != domain.RetiredDataGCContract {
		return "", &policy.Error{Code: domain.CodeUsage, Message: "unknown retirement contract"}
	}
	body, err := json.Marshal(map[string]any{"expected_version": version, "retirement_contract": contract[0]})
	return string(body), err
}

func (e *Executor) lookupIntent(kind domain.OpType, vmID, token, payload string) (domain.Operation, error) {
	op, err := e.Store.GetOperationByClientToken(token)
	if err != nil {
		return op, err
	}
	return op, store.MatchExistingClientToken(op, kind, vmID, payload)
}

func protectionIntent(volumeID string, version int) string {
	encoded, _ := json.Marshal(map[string]any{"volume_id": volumeID, "expected_version": version})
	return string(encoded)
}

func (e *Executor) LookupProtectDataIntent(vmID, volumeID string, version int, token string) (domain.Operation, error) {
	return e.lookupIntent(domain.OpProtectData, vmID, token, protectionIntent(volumeID, version))
}
