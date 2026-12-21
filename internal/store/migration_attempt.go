package store

import (
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

const MigrationAttemptAbandoned = "migration_attempt_abandoned"

// Executor supplies a fresh pinned-peer observation under its live owner. Store
// cannot perform libvirt RPC inside a transaction. This proof never grants delete.
type MigrationRecoveryProof struct {
	Namespace          string `json:"namespace"`
	HostUUID           string `json:"host_uuid"`
	DefinitionAbsent   bool   `json:"definition_absent"`
	DefinitionOwnedOff bool   `json:"definition_owned_off"`
	Replace            bool   `json:"replace"`
}

func (s *Store) MigrationAttemptIsAbandoned(opID, ns string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attemptAbandonedLocked(opID, ns)
}
func (s *Store) attemptAbandonedLocked(opID, ns string) (bool, error) {
	rows, err := s.db.Query(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, opID, MigrationAttemptAbandoned)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err = rows.Scan(&raw); err != nil {
			return false, err
		}
		var p MigrationRecoveryProof
		if err = json.Unmarshal([]byte(raw), &p); err != nil {
			return false, err
		}
		if p.Namespace == ns {
			if !p.Replace || !p.DefinitionAbsent {
				return false, stagingError("invalid abandoned attempt proof")
			}
			return true, nil
		}
	}
	return false, rows.Err()
}

// Resume and abandonment commit together. Existing file/definition receipts,
// original binding/request, source fence and VM tuple remain intact.
func (s *Store) ResumeMigrationOwnedAttempt(opID string, b MigrationBinding, p MigrationRecoveryProof) (domain.Operation, error) {
	return s.transitionMigrationPreparation(opID, &b, func(actual MigrationBinding) error {
		r, found, err := s.migrationStagingLocked(opID, actual)
		if err != nil {
			return err
		}
		if !found || r.Manifest.Namespace != p.Namespace || p.HostUUID != actual.DestHostUUID {
			return stagingError("recovery proof differs from current attempt/physical peer")
		}
		if p.DefinitionAbsent == p.DefinitionOwnedOff {
			return stagingError("recovery requires absent or verified owned-off definition")
		}
		if p.DefinitionOwnedOff {
			done, err := s.copyVerifiedLocked(opID, p.Namespace)
			if err != nil {
				return err
			}
			if !done {
				return stagingError("owned definition proof requires verified copy")
			}
		}
		observe := func() error {
			raw, _ := json.Marshal(p)
			_, err := s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, "migration_attempt_observed", string(raw), float64(time.Now().UnixNano())/1e9)
			return err
		}
		abandoned, err := s.attemptAbandonedLocked(opID, p.Namespace)
		if err != nil {
			return err
		}
		if !p.Replace {
			if abandoned {
				return stagingError("abandoned attempt cannot resume as active")
			}
			return observe()
		}
		if !p.DefinitionAbsent {
			return stagingError("attempt replacement requires absent destination")
		}
		if _, defined, err := s.migrationDefinitionLocked(opID); err != nil {
			return err
		} else if defined {
			return stagingError("defined attempt cannot be abandoned")
		}
		unknown := false
		for _, f := range r.Manifest.Files {
			progress, err := s.uploadProgressLocked(opID, migrationUploadRecord{p.Namespace, f, actual.DestHostUUID})
			if err != nil {
				return err
			}
			unknown = unknown || (progress.Started && !progress.Verified)
		}
		if !unknown && !abandoned {
			return stagingError("replacement requires an uncertain upload intent")
		}
		if abandoned {
			return observe()
		}
		raw, _ := json.Marshal(p)
		_, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, MigrationAttemptAbandoned, string(raw), float64(time.Now().UnixNano())/1e9)
		if err != nil {
			return err
		}
		return observe()
	})
}

// Only the explicit abandoned-attempt path can append a replacement. Neither
// the earlier readiness receipt nor any partial object is modified or deleted.
func (s *Store) RecordMigrationStagingReplacement(opID string, b MigrationBinding, oldNS string, r MigrationStagingReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := r.Validate(opID, b); err != nil {
		return err
	}
	if r.Manifest.Namespace == oldNS {
		return stagingError("replacement must use a fresh namespace")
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
	old, found, err := s.migrationStagingLocked(opID, b)
	if err != nil {
		return err
	}
	if !found || old.Manifest.Namespace != oldNS {
		return stagingError("replacement lost current attempt CAS")
	}
	if filepath.Dir(r.Directory) != filepath.Dir(old.Directory) {
		return stagingError("replacement staging storage root changed")
	}
	abandoned, err := s.attemptAbandonedLocked(opID, oldNS)
	if err != nil {
		return err
	}
	if !abandoned {
		return stagingError("current attempt was not abandoned")
	}
	if _, defined, err := s.migrationDefinitionLocked(opID); err != nil {
		return err
	} else if defined {
		return stagingError("destination definition prevents replacement")
	}
	for rel, sum := range old.SourceSHA256 {
		if r.SourceSHA256[rel] != sum {
			return stagingError("replacement source bytes differ from original attempt")
		}
	}
	// Prevent reselecting any older namespace, not just the immediate parent.
	rows, err := s.db.Query(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, opID, MigrationStagingEvent)
	if err != nil {
		return err
	}
	for rows.Next() {
		var raw string
		var previous MigrationStagingReceipt
		if err = rows.Scan(&raw); err != nil {
			_ = rows.Close()
			return err
		}
		if err = json.Unmarshal([]byte(raw), &previous); err != nil {
			_ = rows.Close()
			return err
		}
		if previous.Manifest.Namespace == r.Manifest.Namespace {
			_ = rows.Close()
			return stagingError("replacement namespace was already used")
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(r)
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, MigrationStagingEvent, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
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
