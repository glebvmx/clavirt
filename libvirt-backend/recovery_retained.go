package libvirtbackend

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type recoveryRetainedRequest struct {
	Plan              store.RestoreRecoveryPlan           `json:"plan"`
	Binding           store.RestoreBinding                `json:"binding"`
	HandoffSHA256     string                              `json:"handoff_sha256"`
	ExpectedXMLSHA256 string                              `json:"expected_xml_sha256"`
	Intent            *store.RecoveryRetainedTargetIntent `json:"intent,omitempty"`
}
type recoveryRetainedProvider struct {
	expected string
	pin      RecoveryHandoffPin
	worker   ColdMigrationWorkerConfig
}

func NewRecoveryRetainedTarget(expected string, pin RecoveryHandoffPin, worker ColdMigrationWorkerConfig) (executor.ColdRecoveryRetainedTargetProvider, error) {
	hash, err := hex.DecodeString(expected)
	if err != nil || len(hash) != 32 || hex.EncodeToString(hash) != expected {
		return nil, fmt.Errorf("retained target requires exact canonical XML digest")
	}
	pinned, pinErr := hex.DecodeString(pin.SHA256)
	if pin.OperationID == "" || pin.Read == nil || pinErr != nil || len(pinned) != 32 || hex.EncodeToString(pinned) != pin.SHA256 {
		return nil, fmt.Errorf("retained target requires the exact original handoff pin")
	}
	if err = worker.Validate(); err != nil {
		return nil, err
	}
	return &recoveryRetainedProvider{expected: expected, pin: pin, worker: worker}, nil
}
func (p *recoveryRetainedProvider) ObserveRetainedTarget(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, h store.RecoverySourceHandoff, g func() error) (store.RecoveryRetainedTargetIntent, error) {
	var out store.RecoveryRetainedTargetIntent
	if err := h.Validate(plan, b); err != nil {
		return out, err
	}
	if err := archiveGuard(ctx, g); err != nil {
		return out, err
	}
	actual, err := p.pin.read(ctx, plan, b, g)
	if err != nil {
		return out, err
	}
	if store.RecoveryProofSHA256(actual) != store.RecoveryProofSHA256(h) {
		return out, fmt.Errorf("retained target handoff differs from configured journal pin")
	}
	n := coldWorkerNode{config: p.worker}
	r, err := n.call(ctx, coldWorkerRequest{Method: "recovery-retained-observe", RecoveryRetained: &recoveryRetainedRequest{plan, b, store.RecoveryProofSHA256(h), p.expected, nil}}, nil, false)
	if err != nil {
		return out, err
	}
	if r.RecoveryRetainedIntent == nil {
		return out, fmt.Errorf("retained target native intent absent")
	}
	out = *r.RecoveryRetainedIntent
	if err = out.Validate(plan, b, h); err != nil {
		return store.RecoveryRetainedTargetIntent{}, err
	}
	if out.DomainSHA256 != p.expected {
		return store.RecoveryRetainedTargetIntent{}, fmt.Errorf("retained target profile changed")
	}
	if _, err = p.pin.read(ctx, plan, b, g); err != nil {
		return out, err
	}
	return out, archiveGuard(ctx, g)
}
func (p *recoveryRetainedProvider) RetireRetainedTarget(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, h store.RecoverySourceHandoff, i store.RecoveryRetainedTargetIntent, g func() error) (store.RecoveryRetainedTargetResult, error) {
	var out store.RecoveryRetainedTargetResult
	if err := i.Validate(plan, b, h); err != nil {
		return out, err
	}
	if i.DomainSHA256 != p.expected {
		return out, fmt.Errorf("retained target profile changed")
	}
	if err := archiveGuard(ctx, g); err != nil {
		return out, err
	}
	actual, err := p.pin.read(ctx, plan, b, g)
	if err != nil {
		return out, err
	}
	if store.RecoveryProofSHA256(actual) != store.RecoveryProofSHA256(h) {
		return out, fmt.Errorf("retained target handoff differs from configured journal pin")
	}
	n := coldWorkerNode{config: p.worker}
	r, err := n.call(ctx, coldWorkerRequest{Method: "recovery-retained-unregister", RecoveryRetained: &recoveryRetainedRequest{plan, b, store.RecoveryProofSHA256(h), p.expected, &i}}, nil, false)
	if err != nil {
		return out, err
	}
	if r.RecoveryRetainedResult == nil {
		return out, fmt.Errorf("retained target native result absent")
	}
	out = *r.RecoveryRetainedResult
	if err = out.Validate(i); err != nil {
		return store.RecoveryRetainedTargetResult{}, err
	}
	if _, err = p.pin.read(ctx, plan, b, g); err != nil {
		return out, err
	}
	return out, archiveGuard(ctx, g)
}
