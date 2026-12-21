package libvirtbackend

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

type recoveryRetainedNode interface {
	Observe() (store.RecoveryRetainedTargetIntent, bool, error)
	UnregisterPreservingData(store.RecoveryRetainedTargetIntent) error
	Close() error
}
type recoveryRetainedFactory func(recoveryRetainedRequest, bool) (recoveryRetainedNode, error)

func serveRecoveryRetainedWorker(r coldWorkerRequest, out io.Writer, open recoveryRetainedFactory) error {
	if r.RecoveryRetained == nil || open == nil || r.Destination != (executor.ColdMigrateDestination{}) || r.LocalBackup != nil || r.LocalRestore != nil || r.PolicySource != nil || r.PolicyVerification != nil || r.Recovery != nil || r.RecoveryResolution != nil || r.RecoveryDefinitionIntent != nil || r.RestoreTarget != nil || r.RestoreIntent != nil {
		return fmt.Errorf("retained registration scope absent/mixed")
	}
	p := r.RecoveryRetained
	if err := p.Plan.Validate(p.Plan.OperationID, p.Binding); err != nil {
		return err
	}
	for _, hash := range []string{p.HandoffSHA256, p.ExpectedXMLSHA256} {
		b, err := hex.DecodeString(hash)
		if err != nil || len(b) != 32 || hex.EncodeToString(b) != hash {
			return fmt.Errorf("retained registration digest invalid")
		}
	}
	if _, err := store.RecoveryRetainedInventorySHA(p.Binding, p.ExpectedXMLSHA256); err != nil {
		return err
	}
	mutate := r.Method == "recovery-retained-unregister"
	if mutate {
		if p.Intent == nil {
			return fmt.Errorf("retained registration lacks durable intent")
		}
		if err := p.Intent.ValidateScope(p.Plan, p.Binding, p.HandoffSHA256); err != nil {
			return err
		}
		if p.Intent.DomainSHA256 != p.ExpectedXMLSHA256 {
			return fmt.Errorf("retained registration original XML pin changed")
		}
	} else if r.Method != "recovery-retained-observe" || p.Intent != nil {
		return fmt.Errorf("invalid retained registration method")
	}
	n, err := open(*p, mutate)
	if err != nil {
		return err
	}
	defer n.Close()
	actual, present, err := n.Observe()
	if err != nil {
		return err
	}
	if present {
		if err = actual.ValidateScope(p.Plan, p.Binding, p.HandoffSHA256); err != nil {
			return err
		}
		if actual.DomainSHA256 != p.ExpectedXMLSHA256 {
			return fmt.Errorf("retained target XML differs from explicit pin")
		}
	}
	response := coldWorkerResponse{Version: 1, OK: true}
	if !mutate {
		if !present {
			return fmt.Errorf("retained target absent; use normal recovery without registration removal")
		}
		response.RecoveryRetainedIntent = &actual
	} else {
		if present {
			if store.RecoveryProofSHA256(actual) != store.RecoveryProofSHA256(*p.Intent) {
				return fmt.Errorf("retained target changed after durable preservation")
			}
			if err = n.UnregisterPreservingData(*p.Intent); err != nil {
				return err
			}
		}
		_, present, err = n.Observe()
		if err != nil {
			return err
		}
		if present {
			return fmt.Errorf("retained target absence not verified")
		}
		response.RecoveryRetainedResult = &store.RecoveryRetainedTargetResult{Schema: 1, IntentSHA256: store.RecoveryProofSHA256(*p.Intent), LocalHostUUID: p.Intent.LocalHostUUID, UUID: p.Intent.UUID, Name: p.Intent.Name, Absent: true}
	}
	return json.NewEncoder(out).Encode(response)
}
