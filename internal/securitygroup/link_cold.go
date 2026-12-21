package securitygroup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// LinkColdProfile is a new private closing-only grant. It preserves the original
// connect scope/digest and pins a different reviewed executable for containment.
// HTTP supplies neither this grant nor a replacement preimage.
type LinkColdProfile struct {
	Schema              int    `json:"schema"`
	OperationID         string `json:"operation_id"`
	VMID                string `json:"vm_id"`
	Version             int    `json:"expected_version"`
	PolicyVersion       int    `json:"expected_policy_version"`
	OriginalScopeSHA256 string `json:"original_scope_sha256"`
	OriginalPlanSHA256  string `json:"original_plan_sha256"`
	LiveSHA256          string `json:"expected_live_sha256"`
	PersistentSHA256    string `json:"expected_persistent_sha256"`
	WorkerSHA256        string `json:"worker_sha256"`
}

func (p LinkColdProfile) Validate() error {
	if p.Schema != 1 || !ipID.MatchString(p.OperationID) || !ipID.MatchString(p.VMID) || p.Version < 1 || p.PolicyVersion < 1 {
		return fmt.Errorf("exact original cold-containment identity required")
	}
	for _, h := range []string{p.OriginalScopeSHA256, p.OriginalPlanSHA256, p.LiveSHA256, p.PersistentSHA256, p.WorkerSHA256} {
		if !profileHash.MatchString(h) {
			return fmt.Errorf("exact cold-containment artifact/preimage pins required")
		}
	}
	return nil
}
func (p LinkColdProfile) Digest() (string, error) {
	if e := p.Validate(); e != nil {
		return "", e
	}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// LinkColdObservation proves that no live runtime or saved runtime survives.
// The old persistent definition remains the authority; current live drift is
// never adopted as the original connect's successful postcondition.
type LinkColdObservation struct {
	UUID             string `json:"uuid"`
	Name             string `json:"name"`
	PersistentSHA256 string `json:"persistent_sha256"`
	Shutoff          bool   `json:"shutoff"`
	Persistent       bool   `json:"persistent"`
	NoManagedSave    bool   `json:"no_managed_save"`
	NoAutostart      bool   `json:"no_autostart"`
	NoAutostartOnce  bool   `json:"no_autostart_once"`
	TapAbsent        bool   `json:"original_tap_absent"`
}

func (o LinkColdObservation) Matches(uuid, name, persistent string) bool {
	return o.UUID == uuid && o.Name == name && o.PersistentSHA256 == persistent && profileHash.MatchString(persistent) && o.Shutoff && o.Persistent && o.NoManagedSave && o.NoAutostart && o.NoAutostartOnce && o.TapAbsent
}
