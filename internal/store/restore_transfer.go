package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

const restoreUploadStarted = "restore_upload_started"
const restoreUploadVerified = "restore_upload_verified"
const restoreCopyVerified = "restore_copy_verified"

type RestoreUploadProgress struct {
	Started  bool `json:"started"`
	Verified bool `json:"verified"`
}
type restoreTransferAudit struct {
	TargetSHA256 string `json:"target_sha256"`
	WorkPath     string `json:"work_path,omitempty"`
}

func RestoreTargetSHA256(r RestoreTargetReceipt) string {
	raw, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func (s *Store) restoreUploadLocked(id string, r RestoreTargetReceipt, path string) (RestoreUploadProgress, error) {
	var p RestoreUploadProgress
	found := false
	for _, f := range r.Files {
		if f.WorkPath == path {
			found = true
		}
	}
	if !found {
		return p, restoreError("upload file outside sealed target")
	}
	rows, err := s.db.Query(`SELECT event,payload FROM operation_audit WHERE operation_id=? AND event IN (?,?) ORDER BY id`, id, restoreUploadStarted, restoreUploadVerified)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var event, raw string
		if err = rows.Scan(&event, &raw); err != nil {
			return p, err
		}
		var a restoreTransferAudit
		if err = json.Unmarshal([]byte(raw), &a); err != nil {
			return p, err
		}
		if a.TargetSHA256 != RestoreTargetSHA256(r) {
			return p, restoreError("upload proof target changed")
		}
		if a.WorkPath != path {
			continue
		}
		if event == restoreUploadStarted {
			p.Started = true
		} else {
			if !p.Started {
				return p, restoreError("verified upload lacks intent")
			}
			p.Verified = true
		}
	}
	return p, rows.Err()
}
func (s *Store) RestoreUpload(id, path string) (RestoreUploadProgress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.restoreTargetLocked(id)
	if err != nil {
		return RestoreUploadProgress{}, err
	}
	return s.restoreUploadLocked(id, r, path)
}
func (s *Store) RestoreCopyVerified(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.restoreTargetLocked(id)
	if err != nil {
		return false, err
	}
	return s.restoreCopyVerifiedLocked(id, r)
}
func (s *Store) restoreCopyVerifiedLocked(id string, r RestoreTargetReceipt) (bool, error) {
	var raw string
	err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, restoreCopyVerified).Scan(&raw)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var a restoreTransferAudit
	if err = json.Unmarshal([]byte(raw), &a); err != nil {
		return false, err
	}
	if a.TargetSHA256 != RestoreTargetSHA256(r) || a.WorkPath != "" {
		return false, restoreError("copy proof target differs")
	}
	return true, nil
}

// Begin is durable BEFORE a native create. An uncertain slot is never created
// again: resume may verify exact bytes, otherwise remains BLOCKED and fenced.
func (s *Store) BeginRestoreUpload(id string, b RestoreBinding, path string) (bool, error) {
	return s.updateRestoreTransfer(id, b, path, restoreUploadStarted)
}
func (s *Store) RecordRestoreUploadVerified(id string, b RestoreBinding, path string) error {
	_, err := s.updateRestoreTransfer(id, b, path, restoreUploadVerified)
	return err
}
func (s *Store) RecordRestoreCopyVerified(id string, b RestoreBinding) error {
	_, err := s.updateRestoreTransfer(id, b, "", restoreCopyVerified)
	return err
}
func (s *Store) updateRestoreTransfer(id string, b RestoreBinding, path, event string) (bool, error) {
	return s.updateRestoreTransferBound(id, b, nil, path, event)
}
func (s *Store) updateRestoreTransferBound(id string, b RestoreBinding, recovery *RestoreRecoveryPlan, path, event string) (bool, error) {

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return false, err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	var r RestoreTargetReceipt
	var err error
	if recovery != nil {
		err = s.checkRecoveryPlanLocked(id, *recovery)
		if err == nil {
			r, err = s.recoveryTargetLocked(id)
		}
	} else {
		err = s.checkRestoreClaimLocked(id, b, "running")
		if err == nil {
			r, err = s.restoreTargetLocked(id)
		}
	}
	if err != nil {
		return false, err
	}
	switch event {
	case restoreCopyVerified:
		for _, f := range r.Files {
			p, e := s.restoreUploadLocked(id, r, f.WorkPath)
			if e != nil {
				return false, e
			}
			if !p.Verified {
				return false, restoreError("copy has unverified upload")
			}
		}
		exists, e := s.restoreCopyVerifiedLocked(id, r)
		if e != nil {
			return false, e
		}
		if exists {
			return false, nil
		}
	case restoreUploadStarted, restoreUploadVerified:
		p, e := s.restoreUploadLocked(id, r, path)
		if e != nil {
			return false, e
		}
		if event == restoreUploadStarted && p.Started {
			return false, nil
		}
		if event == restoreUploadVerified {
			if !p.Started {
				return false, restoreError("upload verify without intent")
			}
			if p.Verified {
				return false, nil
			}
		}
	default:
		return false, restoreError("invalid restore transfer event")
	}
	raw, _ := json.Marshal(restoreTransferAudit{RestoreTargetSHA256(r), path})
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, event, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return false, err
	}
	if err = s.backupCommitLocked(); err != nil {
		return false, err
	}
	done = true
	return true, nil
}
