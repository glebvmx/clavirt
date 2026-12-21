package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const MigrationDefinitionEvent = "migration_defined_off"

type MigrationDefinitionReceipt struct {
	ManifestSHA256 string `json:"manifest_sha256"`
	DomainSHA256   string `json:"domain_sha256"`
	UUID           string `json:"uuid"`
	HostUUID       string `json:"host_uuid"`
}

func (s *Store) MigrationDefinition(opID string) (MigrationDefinitionReceipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.migrationDefinitionLocked(opID)
}

func (s *Store) migrationDefinitionLocked(opID string) (MigrationDefinitionReceipt, bool, error) {
	var r MigrationDefinitionReceipt
	var raw string
	err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, opID, MigrationDefinitionEvent).Scan(&raw)
	if err == sql.ErrNoRows {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	err = json.Unmarshal([]byte(raw), &r)
	return r, true, err
}

// RecordMigrationDefinition is a receipt, not ownership cutover/completion. The
// original plan, source fence, VM state/version and request payload stay intact.
func (s *Store) RecordMigrationDefinition(opID string, b MigrationBinding, r MigrationDefinitionReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := b.Validate(); err != nil {
		return err
	}
	if r.UUID != b.LibvirtUUID || r.HostUUID != b.DestHostUUID || len(r.ManifestSHA256) != 64 || len(r.DomainSHA256) != 64 {
		return &policy.Error{Code: domain.CodeOwnership, Message: "invalid destination definition receipt"}
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkMigrationPreparationLocked(opID, b); err != nil {
		return err
	}
	old, found, err := s.migrationDefinitionLocked(opID)
	if err != nil {
		return err
	}
	if found {
		if old != r {
			return &policy.Error{Code: domain.CodeOwnership, Message: "destination definition receipt changed"}
		}
		return nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, MigrationDefinitionEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		return err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}
