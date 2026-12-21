package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// LiveMigrationRuntime is a trusted backend, never supplied by an HTTP caller.
// Prepare is read-only and must qualify the complete selected native profile.
// Execute must call guard immediately before its ONE native dispatch and return
// only after its bounded local RPC worker has stopped. An RPC return/timeout
// never proves native job completion; this controller never resolves the fence.
// A native backend must retain writer exclusion through worker exit, including
// an orphaned child after control-plane death; a parent-only guard is insufficient.
// Native runtime is separately configured; no automatic cold fallback exists.
type LiveMigrationRuntime interface {
	Prepare(context.Context, domain.VmRecord, ColdMigrateNodeConfig) (LiveMigrationPreparation, error)
	Execute(context.Context, domain.VmRecord, store.LiveMigrationBinding, store.LiveMigrationDispatch, func() error) error
}

type LiveMigrationPreparation struct {
	Profile                json.RawMessage
	NativeInputs           json.RawMessage
	ObservedAt, ValidUntil time.Time
	TimeoutSeconds         int
}

type LiveMigrationController struct {
	Nodes   ColdMigrateNodeConfig
	Runtime LiveMigrationRuntime
}

type LiveMigrateSpec struct {
	VmID            string `json:"vm_id"`
	SourceNode      string `json:"source_node"`
	DestNode        string `json:"dest_node"`
	ExpectedVersion int    `json:"expected_version"`
	IdempotencyKey  string `json:"idempotency_key"`
}

func liveMigrationError(code domain.Code, message string) error {
	return &policy.Error{Code: code, Message: message}
}

// MigrateLive connects the dedicated journal protocol to a separately granted,
// qualified provider. Nil provider/grant refuses BEFORE an intent. Replay only
// reads the original row, including after restart, expiry, or owner changes.
func (e *Executor) MigrateLive(ctx context.Context, spec LiveMigrateSpec) (domain.Operation, error) {
	var op domain.Operation
	if e == nil || e.Store == nil {
		return op, liveMigrationError(domain.CodeUnknownState, "live migration journal unavailable")
	}
	if spec.VmID == "" || spec.SourceNode == "" || spec.DestNode == "" || spec.SourceNode == spec.DestNode || spec.ExpectedVersion < 1 || strings.TrimSpace(spec.IdempotencyKey) == "" {
		return op, liveMigrationError(domain.CodeUsage, "live migration requires exact VM, nodes, version and idempotency key")
	}
	payloadBytes, _ := json.Marshal(spec)
	payload := string(payloadBytes)
	prior, err := e.Store.GetOperationByClientToken(spec.IdempotencyKey)
	if err == nil {
		if prior.OpType != domain.OpLiveMigrate || prior.VmID != spec.VmID || prior.Payload != payload {
			return prior, liveMigrationError(domain.CodeConflict, "idempotency key belongs to another request")
		}
		return prior, nil
	}
	pe, notfound := err.(*policy.Error)
	if !notfound || pe.Code != domain.CodeNotFound {
		return op, err
	}
	c := e.LiveMigration
	if c == nil || c.Runtime == nil {
		return op, liveMigrationError(domain.CodePolicyDeny, "live migration runtime unqualified")
	}
	if err = c.Nodes.Validate(); err != nil {
		return op, liveMigrationError(domain.CodePolicyDeny, "live migration nodes unavailable")
	}
	vm, err := e.Store.GetVM(spec.VmID)
	if err != nil {
		return op, err
	}
	if _, ok := e.AllowLiveMigrateUUID[vm.LibvirtUUID]; !ok {
		return op, liveMigrationError(domain.CodePolicyDeny, "live migration UUID not granted")
	}
	if err = c.Nodes.ValidateRoute(vm, spec.SourceNode, spec.DestNode); err != nil {
		return op, err
	}
	if vm.Version != spec.ExpectedVersion {
		return op, liveMigrationError(domain.CodeOCC, "expected_version mismatch")
	}
	if vm.State != domain.VmActive || !vm.DataProtected || len(vm.ImportedInventory) == 0 || vm.LibvirtName == "" {
		return op, liveMigrationError(domain.CodePolicyDeny, "live migration requires a protected active imported VM")
	}
	p, err := c.Runtime.Prepare(ctx, vm, c.Nodes)
	if err != nil {
		return op, liveMigrationError(domain.CodeUnknownState, "live migration qualification failed")
	}
	if err = ctx.Err(); err != nil {
		return op, err
	}
	now := time.Now()
	if p.ObservedAt.IsZero() || p.ObservedAt.After(now) || now.Sub(p.ObservedAt) > 30*time.Second || !p.ValidUntil.After(now) || p.ValidUntil.After(p.ObservedAt.Add(30*time.Second)) {
		return op, liveMigrationError(domain.CodePolicyDeny, "live migration qualification is not fresh and bounded")
	}
	// Static profile and exact native inputs are sealed by separate receipts.
	b := store.LiveMigrationBinding{Schema: 1, VmID: vm.VmID, Name: vm.Name, LibvirtName: vm.LibvirtName, LibvirtUUID: vm.LibvirtUUID, ExpectedVersion: spec.ExpectedVersion, SourceNode: c.Nodes.Source.ID, SourceHostUUID: c.Nodes.Source.HostUUID, DestNode: c.Nodes.Destination.ID, DestHostUUID: c.Nodes.Destination.HostUUID, Mode: "precopy", Profile: p.Profile, ProfileSHA256: shaText(string(p.Profile))}
	ds := store.LiveMigrationDispatchSpec{NativeInputs: p.NativeInputs, InputsSHA256: shaText(string(p.NativeInputs)), TimeoutSeconds: p.TimeoutSeconds}
	if err = b.Validate(); err != nil {
		return op, err
	}
	if err = ds.Validate(); err != nil {
		return op, err
	}
	current, err := e.Store.GetVM(vm.VmID)
	if err != nil {
		return op, err
	}
	if !reflect.DeepEqual(current, vm) {
		return op, liveMigrationError(domain.CodeOCC, "VM changed during live migration qualification")
	}
	var reused bool
	// Keep the executing owner visible across durable admission, as in cold migration.
	e.liveMu.Lock()
	op, reused, err = e.Store.HoldLiveMigration(spec.IdempotencyKey, payload, b)
	if err == nil && !reused {
		if e.liveOps == nil {
			e.liveOps = map[string]struct{}{}
		}
		e.liveOps[op.OperationID] = struct{}{}
	}
	e.liveMu.Unlock()
	if err != nil || reused {
		return op, err
	}
	defer e.endLive(op.OperationID)
	if e.FaultHold != nil {
		e.FaultHold("live_migration_after_admission")
	}
	// After admission ordinary writers cannot modify this VM under the live fence.
	guardHeld := func() error {
		current, err := e.Store.GetVM(vm.VmID)
		if err != nil {
			return err
		}
		fence, err := e.Store.FencingOpID(vm.VmID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current, vm) || fence != op.OperationID {
			return liveMigrationError(domain.CodeOCC, "original live VM or fence changed")
		}
		if !time.Now().Before(p.ValidUntil) {
			return liveMigrationError(domain.CodePolicyDeny, "live migration qualification expired before dispatch")
		}
		return nil
	}
	if err = guardHeld(); err != nil {
		return op, err
	}
	receipt, fresh, err := e.Store.ReserveLiveMigrationDispatch(op.OperationID, b, ds)
	if err != nil || !fresh {
		return op, err
	}
	// HTTP disconnect does not abort an accepted native job. The RPC budget bounds
	// the local worker only; an unknown hypervisor outcome retains the fence.
	workerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(ds.TimeoutSeconds)*time.Second)
	defer cancel()
	guard := func() error {
		if err := workerCtx.Err(); err != nil {
			return err
		}
		if err := guardHeld(); err != nil {
			return err
		}
		actual, err := e.Store.CheckLiveMigrationDispatch(op.OperationID, b)
		if err != nil {
			return err
		}
		row, err := e.Store.GetOperation(op.OperationID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(actual, receipt) || row.Status != domain.OpBlocked || row.Stage != store.LiveMigrationDispatched {
			return liveMigrationError(domain.CodeUnknownState, "original live dispatch changed")
		}
		return nil
	}
	if err = guard(); err != nil {
		return op, err
	}
	callErr := c.Runtime.Execute(workerCtx, vm, b, receipt, guard)
	outcome := "rpc_returned"
	if callErr != nil || workerCtx.Err() != nil {
		outcome = "worker_failed_or_timed_out"
	}
	if _, err = e.Store.RecordLiveMigrationWorkerExit(op.OperationID, b, outcome); err != nil {
		return op, err
	}
	op, err = e.Store.GetOperation(op.OperationID)
	if err != nil {
		return op, err
	}
	if callErr != nil || workerCtx.Err() != nil {
		return op, liveMigrationError(domain.CodeUnknownState, "live worker ended; reconcile original source and destination, no retry")
	}
	return op, nil // BLOCKED, same source owner/version/fence; never acceptance.
}

// CancelHeldLiveMigration is intentionally not native AbortJob. It resolves only
// the original binding-only held operation. Dispatched/unknown attempts refuse.
func (e *Executor) CancelHeldLiveMigration(opID string) (domain.Operation, error) {
	if e == nil || e.Store == nil {
		return domain.Operation{}, fmt.Errorf("live migration journal unavailable")
	}
	op, err := e.Store.GetOperation(opID)
	if err != nil {
		return domain.Operation{}, err
	}
	if op.OpType != domain.OpLiveMigrate {
		return op, liveMigrationError(domain.CodeUsage, "operation is not a live migration")
	}
	b, err := e.Store.LiveMigrationBinding(opID)
	if err != nil {
		return domain.Operation{}, err
	}
	if _, ok := e.AllowLiveMigrateUUID[b.LibvirtUUID]; !ok {
		return domain.Operation{}, liveMigrationError(domain.CodePolicyDeny, "live migration UUID not granted")
	}
	return e.Store.CancelHeldLiveMigration(opID, b)
}
