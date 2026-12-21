package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type recoveryNativeRequest struct {
	Plan    store.RestoreRecoveryPlan   `json:"plan"`
	Binding store.RestoreBinding        `json:"binding"`
	Inputs  store.RestoreRecoveryInputs `json:"inputs"`
	Target  store.RestoreTargetReceipt  `json:"target"`
}
type recoveryNativeTransferNode interface {
	Ready([]executor.ColdMigrateNetworkFact, string, int64) error
	UploadFresh(context.Context, string, string, executor.ColdMigrateTransferredFile, io.Reader) error
	VerifyFile(string, int64, string) error
	Close() error
}
type recoveryNativeTransferFactory func(recoveryNativeRequest) (recoveryNativeTransferNode, error)

func serveRecoveryTransferWorker(r coldWorkerRequest, data io.Reader, out io.Writer, open recoveryNativeTransferFactory) error {
	if r.Destination != (executor.ColdMigrateDestination{}) {
		return fmt.Errorf("recovery local request cannot select a remote endpoint")
	}
	if r.RecoveryResolution != nil || r.RecoveryDefinitionIntent != nil || r.Recovery == nil || open == nil {
		return fmt.Errorf("recovery local worker binding absent")
	}
	b := r.Recovery
	if err := b.Inputs.Validate(b.Plan, b.Binding); err != nil {
		return err
	}
	if err := b.Target.ValidateRecovery(b.Plan.OperationID, b.Plan, b.Binding, b.Inputs.Artifacts); err != nil {
		return err
	}
	switch r.Method {
	case "recovery-local-ready", "recovery-local-upload", "recovery-local-verify":
	default:
		return fmt.Errorf("unknown recovery local worker method")
	}
	var selected *store.RestoreTargetFile
	if r.Method != "recovery-local-ready" {
		for i := range b.Target.Files {
			f := &b.Target.Files[i]
			if f.WorkPath == r.File.Rel && f.Name == r.Name && f.Bytes == r.File.Size && f.SHA256 == r.File.SHA256 {
				selected = f
			}
		}
		if selected == nil {
			return fmt.Errorf("recovery worker file outside sealed namespace")
		}
	}
	node, err := open(*b)
	if err != nil {
		return err
	}
	defer node.Close()
	needed := int64(0)
	if r.Method == "recovery-local-ready" || r.Method == "recovery-local-upload" {
		needed = r.File.Size
	}
	if needed < 0 {
		return fmt.Errorf("negative recovery bytes")
	}
	if err = node.Ready(r.Networks, b.Target.DomainXML, needed); err != nil {
		return err
	}
	switch r.Method {
	case "recovery-local-upload":
		err = node.UploadFresh(context.Background(), b.Binding.CurrentOwner.SourceVM.VmID, b.Target.Namespace, r.File, data)
	case "recovery-local-verify":
		err = node.VerifyFile(selected.Name, selected.Bytes, selected.SHA256)
	}
	if err != nil {
		return err
	}
	if err = node.Ready(r.Networks, b.Target.DomainXML, 0); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true})
}
