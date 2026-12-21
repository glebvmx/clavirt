package libvirtbackend

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type recoveryNativeDefinitionNode interface {
	recoveryNativeTransferNode
	ObserveRecoveryTarget() (executor.ColdMigrateDefinitionObservation, error)
	DefineRecoveryTarget(string) (string, error)
}

func serveRecoveryDefinitionWorker(r coldWorkerRequest, out io.Writer, open recoveryNativeTransferFactory) error {
	if r.RecoveryResolution != nil || r.Recovery == nil || r.Destination != (executor.ColdMigrateDestination{}) || open == nil {
		return fmt.Errorf("recovery definition binding absent/mixed")
	}
	p := r.Recovery
	if err := p.Inputs.Validate(p.Plan, p.Binding); err != nil {
		return err
	}
	if err := p.Target.ValidateRecovery(p.Plan.OperationID, p.Plan, p.Binding, p.Inputs.Artifacts); err != nil {
		return err
	}
	if r.Method == "recovery-local-define" {
		if r.RecoveryDefinitionIntent == nil {
			return fmt.Errorf("recovery definition intent absent")
		}
		if err := r.RecoveryDefinitionIntent.Validate(p.Plan, p.Binding, p.Inputs, p.Target); err != nil {
			return err
		}
	} else if r.Method != "recovery-local-absence" {
		return fmt.Errorf("unsupported recovery definition method")
	}
	n, err := open(*p)
	if err != nil {
		return err
	}
	defer n.Close()
	node, ok := n.(recoveryNativeDefinitionNode)
	if !ok {
		return fmt.Errorf("local definition capability absent")
	}
	if err = node.Ready(r.Networks, p.Target.DomainXML, 0); err != nil {
		return err
	}
	for _, f := range p.Target.Files {
		if err = node.VerifyFile(f.Name, f.Bytes, f.SHA256); err != nil {
			return err
		}
	}
	observed, err := node.ObserveRecoveryTarget()
	if err != nil {
		return err
	}
	v := p.Binding.CurrentOwner.SourceVM
	response := coldWorkerResponse{Version: 1, OK: true}
	if r.Method == "recovery-local-absence" {
		if observed.Present {
			return fmt.Errorf("new recovery target already exists")
		}
		response.RecoveryAbsence = &store.RecoveryAbsenceProof{Schema: 1, PlanSHA256: store.RestoreRecoveryPlanSHA256(p.Plan), TargetSHA256: store.RestoreTargetSHA256(p.Target), HostUUID: p.Plan.Destination.HostUUID, UUID: v.LibvirtUUID, Name: v.LibvirtName, Absent: true}
	} else {
		if !observed.Present {
			id, e := node.DefineRecoveryTarget(p.Target.DomainXML)
			if e != nil {
				return e
			}
			if id != v.LibvirtUUID {
				return fmt.Errorf("defined recovery UUID differs")
			}
		}
		after, e := node.ObserveRecoveryTarget()
		if e != nil {
			return e
		}
		if !after.Present || after.UUID != v.LibvirtUUID || after.Name != v.LibvirtName || after.State != "shutoff" || after.Autostart || after.AutostartOnce {
			return fmt.Errorf("recovery defined target not persistent cold with boot flags off")
		}
		if err = store.CompareRestoreDefinitionXML(p.Target.DomainXML, after.XML); err != nil {
			return err
		}
		if err = node.Ready(r.Networks, p.Target.DomainXML, 0); err != nil {
			return err
		}
		for _, f := range p.Target.Files {
			if err = node.VerifyFile(f.Name, f.Bytes, f.SHA256); err != nil {
				return err
			}
		}
		d := store.RecoveryDefinitionReceipt{Schema: 1, IntentSHA256: store.RecoveryProofSHA256(*r.RecoveryDefinitionIntent), TargetSHA256: store.RestoreTargetSHA256(p.Target), DomainXML: after.XML, DomainSHA256: store.RecoveryProofSHA256Raw(after.XML)}
		if err = d.Validate(*r.RecoveryDefinitionIntent, p.Target); err != nil {
			return err
		}
		response.RecoveryDefinition = &d
	}
	return json.NewEncoder(out).Encode(response)
}
