package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// BackupOwnerObservation is telemetry, never a lease or permission to execute.
// Owner/OCC/protection/fence come from one SQLite statement (also across handles).
type BackupOwnerObservation struct {
	Schema           int       `json:"schema"`
	VmID             string    `json:"vm_id"`
	UUID             string    `json:"vm_uuid"`
	NodeID           string    `json:"node_id"`
	Version          int       `json:"version"`
	State            string    `json:"state"`
	DataProtected    bool      `json:"data_protected"`
	Fence            *string   `json:"fence"`
	Imported         bool      `json:"imported_inventory_valid"`
	ObservedAt       time.Time `json:"observed_at"`
	ExecutionGranted bool      `json:"execution_granted"`
}

func (s *Store) ObserveBackupOwner(vmID string) (BackupOwnerObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backupOwnerObservationLocked(vmID)
}

func (s *Store) backupOwnerObservationLocked(vmID string) (BackupOwnerObservation, error) {
	o := BackupOwnerObservation{Schema: 1, ObservedAt: time.Now().UTC()}
	var raw string
	var protected int
	var fence sql.NullString
	err := s.db.QueryRow(`SELECT vm_id,state,version,data_protected,fencing_op_id,payload FROM vms WHERE vm_id=?`, vmID).Scan(&o.VmID, &o.State, &o.Version, &protected, &fence, &raw)
	if err == sql.ErrNoRows {
		return o, &policy.Error{Code: domain.CodeNotFound, Message: "backup observation VM missing"}
	}
	if err != nil {
		return o, err
	}
	var payload struct {
		NodeID string `json:"node_id"`
		UUID   string `json:"libvirt_uuid"`
		Import struct {
			Schema int    `json:"schema_version"`
			NodeID string `json:"node_id"`
			UUID   string `json:"libvirt_uuid"`
		} `json:"imported_inventory"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return o, err
	}
	o.NodeID, o.UUID, o.DataProtected = payload.NodeID, payload.UUID, protected == 1
	o.Imported = (payload.Import.Schema == 1 || payload.Import.Schema == 2) && payload.NodeID != "" && payload.UUID != "" && payload.Import.NodeID == payload.NodeID && payload.Import.UUID == payload.UUID
	if fence.Valid && fence.String != "" {
		o.Fence = &fence.String
	}
	return o, nil
}
