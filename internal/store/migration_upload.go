package store

import (
	"encoding/json"
	"fmt"
	"time"
)

const (
	MigrationUploadStarted  = "migration_upload_started"
	MigrationUploadVerified = "migration_upload_verified"
	MigrationCopyVerified   = "migration_copy_verified"
)

type MigrationUploadProgress struct{ Started, Verified bool }
type migrationUploadRecord struct {
	Namespace string                   `json:"namespace"`
	File      MigrationTransferredFile `json:"file"`
	HostUUID  string                   `json:"host_uuid"`
}

func (s *Store) uploadRecordLocked(opID string, b MigrationBinding, ns, rel string) (migrationUploadRecord, error) {
	r, found, err := s.migrationStagingLocked(opID, b)
	if err != nil {
		return migrationUploadRecord{}, err
	}
	if !found || r.Manifest.Namespace != ns {
		return migrationUploadRecord{}, stagingError("upload does not select the sealed attempt")
	}
	if abandoned, err := s.attemptAbandonedLocked(opID, ns); err != nil {
		return migrationUploadRecord{}, err
	} else if abandoned {
		return migrationUploadRecord{}, stagingError("abandoned attempt cannot receive upload receipts")
	}
	for _, f := range r.Manifest.Files {
		if f.Rel == rel {
			return migrationUploadRecord{ns, f, b.DestHostUUID}, nil
		}
	}
	return migrationUploadRecord{}, stagingError("upload file is not in sealed manifest")
}
func (s *Store) uploadProgressLocked(opID string, want migrationUploadRecord) (MigrationUploadProgress, error) {
	var p MigrationUploadProgress
	rows, err := s.db.Query(`SELECT event,payload FROM operation_audit WHERE operation_id=? AND event IN (?,?) ORDER BY id`, opID, MigrationUploadStarted, MigrationUploadVerified)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var event, raw string
		if err = rows.Scan(&event, &raw); err != nil {
			return p, err
		}
		var r migrationUploadRecord
		if err = json.Unmarshal([]byte(raw), &r); err != nil {
			return p, err
		}
		if r.Namespace != want.Namespace || r.File.Rel != want.File.Rel {
			continue
		}
		if r != want {
			return p, stagingError("upload receipt differs from sealed object/physical node")
		}
		switch event {
		case MigrationUploadStarted:
			if p.Started {
				return p, stagingError("duplicate upload intent")
			}
			p.Started = true
		case MigrationUploadVerified:
			if !p.Started || p.Verified {
				return p, stagingError("invalid upload verification ordering")
			}
			p.Verified = true
		}
	}
	return p, rows.Err()
}
func (s *Store) MigrationUpload(opID, ns, rel string) (MigrationUploadProgress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.migrationBindingLocked(opID)
	if err != nil {
		return MigrationUploadProgress{}, err
	}
	r, err := s.uploadRecordLocked(opID, b, ns, rel)
	if err != nil {
		return MigrationUploadProgress{}, err
	}
	return s.uploadProgressLocked(opID, r)
}

// BeginMigrationUpload grants fresh=true exactly once, BEFORE remote effects.
// An existing unverified intent is uncertain, never permission to upload again.
func (s *Store) BeginMigrationUpload(opID string, b MigrationBinding, ns, rel string) (bool, error) {
	return s.recordMigrationUpload(opID, b, ns, rel, false)
}
func (s *Store) RecordMigrationUploadVerified(opID string, b MigrationBinding, ns, rel string) error {
	_, err := s.recordMigrationUpload(opID, b, ns, rel, true)
	return err
}
func (s *Store) recordMigrationUpload(opID string, b MigrationBinding, ns, rel string, verify bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := b.Validate(); err != nil {
		return false, err
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkMigrationPreparationLocked(opID, b); err != nil {
		return false, err
	}
	r, err := s.uploadRecordLocked(opID, b, ns, rel)
	if err != nil {
		return false, err
	}
	p, err := s.uploadProgressLocked(opID, r)
	if err != nil {
		return false, err
	}
	if verify {
		if !p.Started {
			return false, stagingError("upload verification has no durable intent")
		}
		if p.Verified {
			return false, nil
		}
	} else if p.Started {
		return false, nil
	}
	event := MigrationUploadStarted
	if verify {
		event = MigrationUploadVerified
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, event, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return false, err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		return false, err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return false, err
	}
	committed = true
	return true, nil
}

func (s *Store) MigrationCopyIsVerified(opID, ns string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.copyVerifiedLocked(opID, ns)
}
func (s *Store) copyVerifiedLocked(opID, ns string) (bool, error) {
	rows, err := s.db.Query(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=?`, opID, MigrationCopyVerified)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var got string
		if err = rows.Scan(&got); err != nil {
			return false, err
		}
		var p struct {
			Namespace string `json:"namespace"`
		}
		if err = json.Unmarshal([]byte(got), &p); err != nil {
			return false, err
		}
		if p.Namespace == ns {
			return true, nil
		}
	}
	return false, rows.Err()
}
func (s *Store) RecordMigrationCopyVerified(opID string, b MigrationBinding, ns string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := b.Validate(); err != nil {
		return err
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
	r, found, err := s.migrationStagingLocked(opID, b)
	if err != nil {
		return err
	}
	if !found || r.Manifest.Namespace != ns {
		return stagingError("copy does not select sealed attempt")
	}
	if abandoned, err := s.attemptAbandonedLocked(opID, ns); err != nil {
		return err
	} else if abandoned {
		return stagingError("abandoned attempt cannot complete copy")
	}
	for _, f := range r.Manifest.Files {
		p, err := s.uploadProgressLocked(opID, migrationUploadRecord{ns, f, b.DestHostUUID})
		if err != nil {
			return err
		}
		if !p.Verified {
			return fmt.Errorf("migration copy lacks verified file %s", f.Rel)
		}
	}
	done, err := s.copyVerifiedLocked(opID, ns)
	if err != nil {
		return err
	}
	if done {
		return nil
	}
	raw, _ := json.Marshal(struct {
		Namespace string `json:"namespace"`
	}{ns})
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES (?,?,?,?)`, opID, MigrationCopyVerified, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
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
