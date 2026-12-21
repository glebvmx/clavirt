package executor

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// ConfiguredCopy exposes one server-pinned offline-copy profile. There is no
// request-supplied XML/path, Start, delete, original-VM mutation or broad create.
type ConfiguredCopy interface {
	Binding() store.CopyBinding
	Preview(context.Context) error
	Prepare(context.Context, string) (importvm.Preview, error)
	Verify(context.Context, string) (importvm.Preview, error)
}

// CopyDefinitionRecovery is explicit original-intent recovery of verified files.
// Ordinary resume remains verification-only. No copying or power is granted.
type CopyDefinitionRecovery interface {
	RecoverDefinition(context.Context, string) (importvm.Preview, error)
}
type CopyRequest struct {
	DefineRetained  bool
	ProfileSHA256   string
	ExpectedVersion int
	ClientToken     string
}
type CopyResult struct {
	Operation domain.Operation `json:"operation"`
	VM        *domain.VmRecord `json:"vm,omitempty"`
	Reused    bool             `json:"reused"`
}

func (e *Executor) copyBinding() (store.CopyBinding, error) {
	if e == nil || !e.DenyHostMutate || e.ConfiguredCopy == nil {
		return store.CopyBinding{}, denyHostMutateErr()
	}
	b := e.ConfiguredCopy.Binding()
	u, err := ParseAllowHostMutateUUID(b.VM.LibvirtUUID)
	if err != nil || u != b.VM.LibvirtUUID || u == DemoLibvirtUUID || u == "00000000-0000-0000-0000-000000000000" {
		return b, denyHostMutateErr()
	}
	if _, bad := neighborLibvirtUUID[u]; bad {
		return b, denyHostMutateErr()
	}
	if _, ok := e.AllowPrepareCopyUUID[u]; !ok {
		return b, denyHostMutateErr()
	}
	return b, nil
}
func (e *Executor) PreviewCopy(ctx context.Context) (map[string]any, error) {
	b, err := e.copyBinding()
	if err != nil {
		return nil, err
	}
	if err = e.ConfiguredCopy.Preview(ctx); err != nil {
		return nil, err
	}
	return map[string]any{"profile_sha256": b.ProfileSHA256, "node_id": b.VM.NodeID, "host_uuid": b.HostUUID, "libvirt_uuid": b.VM.LibvirtUUID, "name": b.VM.Name, "runtime_compatible": true, "boot_verified": false, "guest_access_verified": false, "execution_granted": false}, nil
}
func (e *Executor) PrepareCopy(ctx context.Context, r CopyRequest, resume bool) (out CopyResult, err error) {
	b, err := e.copyBinding()
	if err != nil {
		return out, err
	}
	var recovery CopyDefinitionRecovery
	if r.DefineRetained {
		if !resume {
			return out, &policy.Error{Code: domain.CodeUsage, Message: "define_retained requires original-intent resume"}
		}
		var ok bool
		recovery, ok = e.ConfiguredCopy.(CopyDefinitionRecovery)
		if !ok {
			return out, denyHostMutateErr()
		}
	}
	if r.ProfileSHA256 != b.ProfileSHA256 || r.ExpectedVersion != 0 || r.ClientToken == "" || len(r.ClientToken) > 256 {
		return out, &policy.Error{Code: domain.CodeUsage, Message: "copy profile, expected_version=0 and client_token required"}
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	e.liveMu.Lock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	if resume {
		if _, err = e.Store.GetOperationByClientToken(r.ClientToken); err != nil {
			e.liveMu.Unlock()
			return out, err
		}
	}
	op, reused, err := e.Store.AdmitCopy(b, r.ClientToken)
	out.Operation, out.Reused = op, reused
	if err != nil {
		e.liveMu.Unlock()
		return out, err
	}
	if reused && op.Status == domain.OpSucceeded {
		e.liveMu.Unlock()
		vm, readErr := e.Store.PreparedCopyVM(op.OperationID)
		out.VM = &vm
		return out, readErr
	}
	if reused && !resume {
		e.liveMu.Unlock()
		return out, nil
	}
	if _, busy := e.liveOps[op.OperationID]; busy {
		e.liveMu.Unlock()
		return out, &policy.Error{Code: domain.CodeConflict, Message: "copy worker still live"}
	}
	if resume {
		op, err = e.Store.ResumeCopy(op.OperationID, b)
		if err != nil {
			e.liveMu.Unlock()
			return out, err
		}
		out.Operation = op
	}
	e.liveOps[op.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(op.OperationID)
	defer func() {
		if err != nil {
			blocked, blockErr := e.Store.BlockCopy(op.OperationID)
			if blockErr == nil {
				out.Operation = blocked
			} else {
				err = fmt.Errorf("copy failed and journal block failed: %w", blockErr)
			}
		}
	}()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		actual, err := e.copyBinding()
		if err != nil {
			return err
		}
		if actual.ProfileSHA256 != b.ProfileSHA256 || actual.HostUUID != b.HostUUID {
			return fmt.Errorf("copy profile changed")
		}
		return e.Store.CheckCopy(op.OperationID, b)
	}
	if err = guard(); err != nil {
		return out, err
	}
	var p importvm.Preview
	if r.DefineRetained {
		p, err = recovery.RecoverDefinition(ctx, op.OperationID)
	} else if resume {
		p, err = e.ConfiguredCopy.Verify(ctx, op.OperationID)
	} else {
		p, err = e.ConfiguredCopy.Prepare(ctx, op.OperationID)
	}
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	if !p.Supported || p.UUID != b.VM.LibvirtUUID || p.Name != b.VM.Name || p.NodeID != b.VM.NodeID || p.State != "shutoff" {
		return out, fmt.Errorf("prepared copy inventory differs")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return out, err
	}
	vm, finished, err := e.Store.CompleteCopy(op.OperationID, b, raw)
	if err != nil {
		return out, err
	}
	out.Operation = finished
	out.VM = &vm
	return out, nil
}
