//go:build linux && (!cgo || !libvirt)

package libvirtbackend

import (
	"context"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

func prepareNativeLivePrecopy(context.Context, domain.VmRecord, LivePrecopyProfile) (executor.LiveMigrationPreparation, error) {
	return executor.LiveMigrationPreparation{}, fmt.Errorf("native live backend unavailable")
}

func nativeLiveSourceJob(context.Context, domain.VmRecord, store.LiveMigrationBinding, store.LiveMigrationDispatch, LivePrecopyProfile) (bool, error) {
	return false, fmt.Errorf("native live control unavailable")
}
func nativeLiveOutcome(context.Context, domain.VmRecord, store.LiveMigrationBinding, store.LiveMigrationDispatch, LivePrecopyProfile) (store.LiveMigrationOutcomeProof, error) {
	return store.LiveMigrationOutcomeProof{}, fmt.Errorf("native live control unavailable")
}
