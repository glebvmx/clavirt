//go:build libvirt

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

type recoveryHandoffConfig struct {
	RetainedXMLSHA256 string                           `json:"retained_xml_sha256,omitempty"`
	Schema            int                              `json:"schema"`
	Role              string                           `json:"role"`
	UUID              string                           `json:"uuid"`
	Source            libvirtbackend.LocalBackupSource `json:"source"`
	Target            store.RestoreRecoveryDestination `json:"target"`
	OperationID       string                           `json:"operation_id,omitempty"`
	HandoffSHA256     string                           `json:"handoff_sha256,omitempty"`
}

func loadRecoveryHandoff(path, grant, node string, deny, native bool) (*recoveryHandoffConfig, error) {
	if path == "" {
		return nil, nil
	}
	if grant == "" || !deny || !native {
		return nil, fmt.Errorf("handoff requires native local backend, deny-host-mutate and exact restore grant")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Size() > 64<<10 || st.Mode().Perm()&0077 != 0 || (owner.Uid != 0 && int(owner.Uid) != os.Geteuid()) {
		return nil, fmt.Errorf("handoff config requires owner-only regular file <=64KiB")
	}
	var c recoveryHandoffConfig
	dec := json.NewDecoder(io.LimitReader(f, 64<<10+1))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&c); err != nil {
		return nil, err
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("handoff config trailing data")
	}
	id, err := executor.ParseAllowHostMutateUUID(grant)
	if err != nil || id == "00000000-0000-0000-0000-000000000000" || c.UUID != id || c.Schema != 1 {
		return nil, fmt.Errorf("handoff schema/UUID grant differs")
	}
	if err = c.Source.Validate(); err != nil {
		return nil, err
	}
	if err = c.Target.ValidateTarget(c.Source.ID, c.Source.HostUUID); err != nil {
		return nil, err
	}
	switch c.Role {
	case "source":
		if node != c.Source.ID || c.OperationID != "" || c.HandoffSHA256 != "" || c.RetainedXMLSHA256 != "" {
			return nil, fmt.Errorf("source handoff cannot consume a target pin")
		}
	case "target":
		hash, err := hex.DecodeString(c.HandoffSHA256)
		if node != c.Target.NodeID || c.OperationID == "" || err != nil || len(hash) != 32 || hex.EncodeToString(hash) != c.HandoffSHA256 {
			return nil, fmt.Errorf("target handoff requires original operation and canonical digest")
		}
		if c.RetainedXMLSHA256 != "" {
			h, err := hex.DecodeString(c.RetainedXMLSHA256)
			if err != nil || len(h) != 32 || hex.EncodeToString(h) != c.RetainedXMLSHA256 {
				return nil, fmt.Errorf("retained target requires canonical XML pin")
			}
		}
	default:
		return nil, fmt.Errorf("handoff requires explicit source or target role")
	}
	return &c, nil
}
func wireRecoveryHandoff(ex *executor.Executor, c recoveryHandoffConfig, host, work, stage string, worker libvirtbackend.ColdMigrationWorkerConfig) error {
	switch c.Role {
	case "source":
		if host != c.Source.HostUUID {
			return fmt.Errorf("handoff producer is not the local source")
		}
		sealer, identity, err := libvirtbackend.NewRecoverySourceSealer(c.Source, worker)
		if err != nil {
			return err
		}
		ex.ColdRecoverySourceSealer = sealer
		ex.ColdRestoreArtifacts = identity
		ex.AllowRecoverySourceHandoffUUID = map[string]struct{}{c.UUID: {}}
	case "target":
		if host != c.Target.HostUUID {
			return fmt.Errorf("handoff consumer is not the local target")
		}
		p, err := ex.Store.RestoreRecoveryPlan(c.OperationID)
		if err != nil {
			return err
		}
		b, err := ex.Store.RestoreBinding(c.OperationID)
		if err != nil {
			return err
		}
		h, err := ex.Store.RecoverySourceHandoff(c.OperationID)
		if err != nil {
			return err
		}
		if err = h.Validate(p, b); err != nil {
			return err
		}
		if p.Destination != c.Target || b.CurrentOwner.SourceVM.LibvirtUUID != c.UUID || b.CurrentOwner.HostUUID != c.Source.HostUUID || b.CurrentOwner.SourceVM.NodeID != c.Source.ID || store.RecoveryProofSHA256(h) != c.HandoffSHA256 {
			return fmt.Errorf("handoff recovered journal/configuration differs")
		}
		if err = ex.Store.CheckRecoveryPlan(c.OperationID, p); err != nil {
			// Completed target startup allows historical replay only; the ordinary
			// per-phase owner/fence guards still deny reopening any host effect.
			retained, retainedErr := ex.Store.RecoveryRetainedTargetIntent(c.OperationID)
			op, opErr := ex.Store.GetOperation(c.OperationID)
			pendingRetained := retainedErr == nil && opErr == nil && op.Stage == store.RecoveryRetainingTarget && c.RetainedXMLSHA256 == retained.DomainSHA256 && ex.Store.CheckRecoveryRetainedResume(c.OperationID, p) == nil
			// Only the same preserved pending intent may wire an explicit retry.
			if !pendingRetained {
				receipt, readErr := ex.Store.RecoveryResolution(c.OperationID)
				if readErr != nil || receipt.Mode != store.RestoreComplete || receipt.Proof.HandoffSHA256 != c.HandoffSHA256 {
					return err
				}
			}
		}
		pin := libvirtbackend.RecoveryHandoffPin{OperationID: c.OperationID, SHA256: c.HandoffSHA256, Read: ex.Store.RecoverySourceHandoff}
		if c.RetainedXMLSHA256 != "" {
			if _, err = store.RecoveryRetainedInventorySHA(b, c.RetainedXMLSHA256); err != nil {
				return err
			}
			provider, err := libvirtbackend.NewRecoveryRetainedTarget(c.RetainedXMLSHA256, pin, worker)
			if err != nil {
				return err
			}
			ex.ColdRecoveryRetainedTarget = provider
			ex.ColdRecoveryRetainedOperationID = c.OperationID
			ex.AllowRecoveryRetainedTargetUUID = map[string]struct{}{c.UUID: {}}
		}

		input, target, transfer, definition, resolver, err := libvirtbackend.NewSealedColdRecoveryRuntime(c.Source, pin, work, stage, worker)
		if err != nil {
			return err
		}
		ex.ColdRecoveryInputs = input
		ex.ColdRecoveryTarget = target
		ex.ColdRecoveryTransfer = transfer
		ex.ColdRecoveryDefinition = definition
		ex.ColdRecoveryResolver = resolver
	default:
		return fmt.Errorf("handoff role absent")
	}
	ex.ColdRecoveryDestination = &c.Target
	ex.AllowColdRestoreUUID = map[string]struct{}{c.UUID: {}}
	return nil
}
