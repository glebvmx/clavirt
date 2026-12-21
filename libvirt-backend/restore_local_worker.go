package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"reflect"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type localRestoreNativeNode interface {
	restoreResolutionNode
	CheckCapacity(int64) error
	UploadFresh(context.Context, string, string, executor.ColdMigrateTransferredFile, io.Reader) error
	Close() error
}
type localRestoreFactory func(LocalBackupSource) (localRestoreNativeNode, error)

func serveLocalRestoreWorker(r coldWorkerRequest, data io.Reader, out io.Writer, open localRestoreFactory) error {
	clean := coldWorkerRequest{Version: r.Version, Method: r.Method, LocalRestore: r.LocalRestore, VM: r.VM, RestoreTarget: r.RestoreTarget, RestoreIntent: r.RestoreIntent, RestoreMode: r.RestoreMode, Networks: r.Networks, File: r.File}
	if !reflect.DeepEqual(clean, r) {
		return fmt.Errorf("unexpected local restore fields")
	}
	if r.LocalRestore == nil || r.Destination != (executor.ColdMigrateDestination{}) || r.LocalBackup != nil || r.PolicySource != nil || r.PolicyVerification != nil || r.Recovery != nil || r.RecoveryResolution != nil || r.RecoveryDefinitionIntent != nil || open == nil {
		return fmt.Errorf("mixed or absent local restore scope")
	}
	s := *r.LocalRestore
	if err := s.bind(r.VM); err != nil {
		return err
	}
	switch r.Method {
	case "restore-local-ready", "restore-local-upload", "restore-local-verify", "restore-local-define", "restore-local-resolve":
	default:
		return fmt.Errorf("unsupported local restore method")
	}
	if r.Method != "restore-local-resolve" && r.RestoreTarget == nil {
		return fmt.Errorf("local restore target absent")
	}
	if r.Method != "restore-local-resolve" && r.RestoreMode != "" {
		return fmt.Errorf("mixed local restore mode")
	}
	if r.Method == "restore-local-define" && r.RestoreIntent == nil {
		return fmt.Errorf("local restore definition intent absent")
	}
	if r.RestoreTarget != nil {
		t := r.RestoreTarget
		if t.NodeID != s.ID || t.HostUUID != s.HostUUID || t.Root != s.Root || t.Pool != s.Pool || len(t.Files) == 0 {
			return fmt.Errorf("local restore target repinned")
		}
		ns, err := (store.MigrationTransferManifest{Namespace: t.Namespace}).NamespaceKey(t.OperationID)
		if err != nil || ns != t.Namespace || ns == "" {
			return fmt.Errorf("invalid local restore namespace")
		}
	}
	var selected *store.RestoreTargetFile
	if r.Method == "restore-local-upload" || r.Method == "restore-local-verify" {
		for i := range r.RestoreTarget.Files {
			f := &r.RestoreTarget.Files[i]
			name, err := store.MigrationDestinationObject(r.VM.VmID, r.RestoreTarget.Namespace, f.WorkPath)
			if err != nil || name != f.Name || f.Bytes <= 0 {
				return fmt.Errorf("invalid local restore object mapping")
			}
			if f.WorkPath == r.File.Rel && f.Bytes == r.File.Size && f.SHA256 == r.File.SHA256 {
				if selected != nil {
					return fmt.Errorf("ambiguous local restore object")
				}
				selected = f
			}
		}
		if selected == nil {
			return fmt.Errorf("local restore file outside sealed target")
		}
	}
	n, err := open(s)
	if err != nil {
		return err
	}
	defer n.Close()
	id, err := n.Identity()
	if err != nil || id != s.ColdMigrateNodeIdentity {
		return fmt.Errorf("local restore physical host differs")
	}
	response := coldWorkerResponse{Version: 1, OK: true}
	switch r.Method {
	case "restore-local-define":
		proof, err := defineRestoreDomainBound(n, s.metadata(), r.VM, *r.RestoreTarget, *r.RestoreIntent, r.Networks)
		if err != nil {
			return err
		}
		response.RestoreDefinition = &proof
	case "restore-local-resolve":
		proof, err := resolveRestoreDomainBound(n, s.metadata(), r.VM, r.RestoreMode, r.RestoreTarget, r.RestoreIntent)
		if err != nil {
			return err
		}
		response.RestoreResolution = &proof
	default:
		// Both original and fresh targets must be disjoint from peer resources.
		// Unknown/active source refuses before capacity checks or any upload.
		observe := func() (executor.BackupSourceObservation, error) {
			if err := checkRestorePeerScope(n, r.VM, r.RestoreTarget, nil); err != nil {
				return executor.BackupSourceObservation{}, err
			}
			o, err := n.ObserveBackupSource(r.VM)
			if err != nil {
				return o, err
			}
			return validateBackupSourceResponse(s.metadata(), r.VM, &o)
		}
		before, err := observe()
		if err != nil {
			return err
		}
		for _, old := range before.Files {
			for _, f := range r.RestoreTarget.Files {
				if old.SourcePath == filepath.Join(s.Root, f.Name) {
					return fmt.Errorf("local restore aliases source DATA")
				}
			}
		}
		if r.Method == "restore-local-ready" {
			if r.File.Size < 0 {
				return fmt.Errorf("negative local restore capacity")
			}
			if err = n.CheckNetworks(r.Networks); err != nil {
				return err
			}
			if err = n.CheckRuntime(r.RestoreTarget.DomainXML); err != nil {
				return err
			}
			if err = n.CheckCapacity(r.File.Size); err != nil {
				return err
			}
		} else if r.Method == "restore-local-upload" {
			if err = n.UploadFresh(context.Background(), r.VM.VmID, r.RestoreTarget.Namespace, r.File, data); err != nil {
				return err
			}
		} else {
			if err = n.VerifyFile(selected.Name, selected.Bytes, selected.SHA256); err != nil {
				return err
			}
		}
		after, err := observe()
		if err != nil {
			return err
		}
		if after.MetadataSHA256 != before.MetadataSHA256 {
			return fmt.Errorf("local restore source drift during transfer")
		}
	}
	return json.NewEncoder(out).Encode(response)
}
