package libvirtbackend

import (
	"context"
	"fmt"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type coldRecoveryDefinition struct{ *coldRecoveryTransfer }
type recoveryDefinitionLease struct{ *recoveryTransferLease }

func NewColdRecoveryDefinition(source executor.ColdMigrateDestination, work, stage string, worker ColdMigrationWorkerConfig) (executor.ColdRecoveryDefinitionProvider, error) {
	p, err := NewColdRecoveryTransfer(source, work, stage, worker)
	if err != nil {
		return nil, err
	}
	return &coldRecoveryDefinition{p.(*coldRecoveryTransfer)}, nil
}
func (p *coldRecoveryDefinition) OpenRecoveryDefinition(ctx context.Context, plan store.RestoreRecoveryPlan, b store.RestoreBinding, input store.RestoreRecoveryInputs, target store.RestoreTargetReceipt, g func() error) (executor.ColdRecoveryDefinitionLease, error) {
	l, err := p.OpenRecoveryTransfer(ctx, plan, b, input, target, g)
	if err != nil {
		return nil, err
	}
	return &recoveryDefinitionLease{l.(*recoveryTransferLease)}, nil
}
func (l *recoveryDefinitionLease) ObserveAbsence(ctx context.Context, g func() error) (store.RecoveryAbsenceProof, error) {
	var out store.RecoveryAbsenceProof
	if err := l.guard(ctx, g); err != nil {
		return out, err
	}
	n := coldWorkerNode{config: l.provider.worker}
	r, err := n.call(ctx, coldWorkerRequest{Method: "recovery-local-absence", Recovery: &l.scope, Networks: l.networks}, nil, true)
	if err != nil {
		return out, err
	}
	if r.RecoveryAbsence == nil {
		return out, fmt.Errorf("recovery absence proof missing")
	}
	if err = l.guard(ctx, g); err != nil {
		return out, err
	}
	return *r.RecoveryAbsence, nil
}
func (l *recoveryDefinitionLease) Define(ctx context.Context, i store.RecoveryDefinitionIntent, g func() error) (store.RecoveryDefinitionReceipt, error) {
	var out store.RecoveryDefinitionReceipt
	if err := i.Validate(l.scope.Plan, l.scope.Binding, l.scope.Inputs, l.scope.Target); err != nil {
		return out, err
	}
	if err := l.guard(ctx, g); err != nil {
		return out, err
	}
	n := coldWorkerNode{config: l.provider.worker}
	r, err := n.call(ctx, coldWorkerRequest{Method: "recovery-local-define", Recovery: &l.scope, RecoveryDefinitionIntent: &i, Networks: l.networks}, nil, true)
	if err != nil {
		return out, err
	}
	if r.RecoveryDefinition == nil {
		return out, fmt.Errorf("recovery definition proof missing")
	}
	out = *r.RecoveryDefinition
	if err = out.Validate(i, l.scope.Target); err != nil {
		return out, err
	}
	return out, l.guard(ctx, g)
}
