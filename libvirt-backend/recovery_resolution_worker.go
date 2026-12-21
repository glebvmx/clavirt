package libvirtbackend

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type recoveryResolutionRequest struct {
	Plan    store.RestoreRecoveryPlan       `json:"plan"`
	Binding store.RestoreBinding            `json:"binding"`
	Mode    string                          `json:"mode"`
	Inputs  *store.RestoreRecoveryInputs    `json:"inputs,omitempty"`
	Target  *store.RestoreTargetReceipt     `json:"target,omitempty"`
	Intent  *store.RecoveryDefinitionIntent `json:"intent,omitempty"`
}
type recoveryNativeResolverNode interface {
	ObserveRecoveryTarget() (executor.ColdMigrateDefinitionObservation, error)
	CheckOwnedCold() error
	VerifyCompletion([]executor.ColdMigrateNetworkFact) error
	UndefineOwned() error
	Close() error
}
type recoveryNativeResolverFactory func(recoveryResolutionRequest) (recoveryNativeResolverNode, error)

func serveRecoveryResolutionWorker(r coldWorkerRequest, out io.Writer, open recoveryNativeResolverFactory) error {
	if open == nil || r.Method != "recovery-local-resolve" || r.RecoveryDefinitionIntent != nil || r.RecoveryResolution == nil || r.Recovery != nil || r.Destination != (executor.ColdMigrateDestination{}) {
		return fmt.Errorf("mixed/absent recovery resolver binding")
	}
	p := r.RecoveryResolution
	if err := p.Plan.Validate(p.Plan.OperationID, p.Binding); err != nil {
		return err
	}
	if p.Mode != store.RestoreComplete && p.Mode != store.RestoreAbort {
		return fmt.Errorf("invalid recovery direction")
	}
	if p.Inputs != nil {
		if err := p.Inputs.Validate(p.Plan, p.Binding); err != nil {
			return err
		}
	}
	if p.Target != nil {
		if p.Inputs == nil {
			return fmt.Errorf("target without recovery inputs")
		}
		if err := p.Target.ValidateRecovery(p.Plan.OperationID, p.Plan, p.Binding, p.Inputs.Artifacts); err != nil {
			return err
		}
	}
	if p.Intent != nil {
		if p.Target == nil || p.Inputs == nil {
			return fmt.Errorf("definition without recovery target")
		}
		if err := p.Intent.Validate(p.Plan, p.Binding, *p.Inputs, *p.Target); err != nil {
			return err
		}
	}
	if p.Mode == store.RestoreComplete && (p.Inputs == nil || p.Target == nil || p.Intent == nil) {
		return fmt.Errorf("completion lacks full recovery definition")
	}
	node, err := open(*p)
	if err != nil {
		return err
	}
	defer node.Close()
	proof := store.RecoveryResolutionProof{Schema: 1, Mode: p.Mode, PlanSHA256: store.RestoreRecoveryPlanSHA256(p.Plan), LocalHostUUID: p.Plan.Destination.HostUUID}
	if p.Target != nil {
		proof.TargetSHA256 = store.RestoreTargetSHA256(*p.Target)
	}
	if p.Intent != nil {
		proof.IntentSHA256 = store.RecoveryProofSHA256(*p.Intent)
	}
	observed, err := node.ObserveRecoveryTarget()
	if err != nil {
		return err
	}
	if p.Mode == store.RestoreAbort {
		if observed.Present {
			if p.Intent == nil || p.Target == nil {
				return fmt.Errorf("target present without owned definition intent")
			}
			if err = node.CheckOwnedCold(); err != nil {
				return err
			}
			if err = node.UndefineOwned(); err != nil {
				return err
			}
		}
		after, e := node.ObserveRecoveryTarget()
		if e != nil {
			return e
		}
		if after.Present {
			return fmt.Errorf("recovery abort target still present")
		}
		proof.TargetAbsent = true
	} else {
		if !observed.Present {
			return fmt.Errorf("recovery completion target absent")
		}
		if err = node.CheckOwnedCold(); err != nil {
			return err
		}
		if err = node.VerifyCompletion(r.Networks); err != nil {
			return err
		}
		after, e := node.ObserveRecoveryTarget()
		if e != nil {
			return e
		}
		v := p.Binding.CurrentOwner.SourceVM
		if !after.Present || after.UUID != v.LibvirtUUID || after.Name != v.LibvirtName || after.State != "shutoff" || after.Autostart || after.AutostartOnce {
			return fmt.Errorf("recovery target changed during completion")
		}
		if err = store.CompareRestoreDefinitionXML(p.Target.DomainXML, after.XML); err != nil {
			return err
		}
		proof.TargetCold, proof.TargetBytesVerified, proof.DomainXML = true, true, after.XML
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, RecoveryResolution: &proof})
}
