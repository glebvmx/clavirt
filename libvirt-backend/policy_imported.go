package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

func serveImportedPolicyWorker(r coldWorkerRequest, out io.Writer, observe func(ImportedBackupSource, domain.VmRecord) (policySourceObservation, error)) error {
	clean := coldWorkerRequest{Version: 1, Method: "policy-imported-source-observe", PolicyImported: r.PolicyImported, VM: r.VM}
	if r.PolicyImported == nil || !reflect.DeepEqual(r, clean) || observe == nil {
		return fmt.Errorf("mixed/invalid imported policy metadata scope")
	}
	if _, err := r.PolicyImported.graphInventory(r.VM); err != nil {
		return err
	}
	if r.VM.State != domain.VmActive {
		return fmt.Errorf("managed imported policy requires active source")
	}
	o, err := observe(*r.PolicyImported, r.VM)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, PolicySource: &o})
}

func (c ColdMigrationWorkerConfig) ObserveImportedPolicySource(ctx context.Context, s ImportedBackupSource, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
	return c.observeImportedPolicySource(ctx, s, vm, nil)
}
func (c ColdMigrationWorkerConfig) observeImportedPolicySource(ctx context.Context, s ImportedBackupSource, vm domain.VmRecord, command func(context.Context) *exec.Cmd) (executor.ColdMigrateNodeIdentity, error) {
	var zero executor.ColdMigrateNodeIdentity
	if ctx.Err() != nil || vm.State != domain.VmActive {
		return zero, fmt.Errorf("managed imported policy source unavailable")
	}
	if _, err := s.graphInventory(vm); err != nil {
		return zero, err
	}
	n := coldWorkerNode{config: c, command: command}
	r, err := n.call(ctx, coldWorkerRequest{Method: "policy-imported-source-observe", PolicyImported: &s, VM: vm}, nil, false)
	if err != nil {
		return zero, err
	}
	o := r.PolicySource
	if o == nil || o.Identity != s.ColdMigrateNodeIdentity || o.OwnerSHA256 != policyOwnerSHA(vm) || !policyDigest.MatchString(o.PersistentXMLSHA256) || !policyDigest.MatchString(o.RuntimeXMLSHA256) || !policyDigest.MatchString(o.FilesSHA256) {
		return zero, fmt.Errorf("managed imported policy source proof differs")
	}
	return o.Identity, ctx.Err()
}
