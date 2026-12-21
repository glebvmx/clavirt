package store

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"math"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const MigrationStagingEvent = "migration_staged"

type MigrationTransferredFile struct {
	Rel    string `json:"rel"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type MigrationTransferManifest struct {
	OperationID string                     `json:"operation_id"`
	PlanSHA256  string                     `json:"plan_sha256"`
	Files       []MigrationTransferredFile `json:"files"`
	Namespace   string                     `json:"namespace,omitempty"`
}
type MigrationStagingReceipt struct {
	Schema       int                       `json:"schema"`
	Directory    string                    `json:"directory"`
	Manifest     MigrationTransferManifest `json:"manifest"`
	SourceSHA256 map[string]string         `json:"source_sha256"`
}

var migrationComponent = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// NamespaceKey supports old definition-only manifests without a namespace.
// New staging attempts must have a separate random suffix bound to the op ID.
func (m MigrationTransferManifest) NamespaceKey(opID string) (string, error) {
	if len(opID) > 64 || !migrationComponent.MatchString(opID) {
		return "", stagingError("invalid migration operation ID")
	}
	if m.Namespace == "" {
		return opID, nil
	}
	if len(m.Namespace) > 64 || !strings.HasPrefix(m.Namespace, opID+"-") {
		return "", stagingError("attempt namespace belongs to another operation")
	}
	suffix := strings.TrimPrefix(m.Namespace, opID+"-")
	if len(suffix) != 16 || !migrationSHA(suffix, 8) {
		return "", stagingError("invalid migration attempt namespace")
	}
	return m.Namespace, nil
}
func stagingError(message string) error {
	return &policy.Error{Code: domain.CodeOwnership, Message: message}
}
func migrationSHA(s string, size int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == size && strings.ToLower(s) == s
}

func (r MigrationStagingReceipt) Validate(opID string, b MigrationBinding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	m := r.Manifest
	ns, err := m.NamespaceKey(opID)
	if err != nil {
		return err
	}
	if r.Schema != 1 || m.Namespace == "" || m.OperationID != opID || m.PlanSHA256 != b.PlanSHA256 || !filepath.IsAbs(r.Directory) || filepath.Clean(r.Directory) != r.Directory || filepath.Base(filepath.Dir(r.Directory)) != ".migration-staging" || !strings.HasPrefix(filepath.Base(r.Directory), ns+"-") {
		return stagingError("staging receipt identity/path differs from operation")
	}
	var plan struct{ Files []struct{ DestRel string } }
	if err := json.Unmarshal(b.Plan, &plan); err != nil {
		return err
	}
	if len(plan.Files) == 0 || len(m.Files) != len(plan.Files) || len(r.SourceSHA256) != len(plan.Files) {
		return stagingError("staging receipt has incomplete file inventory")
	}
	expected := map[string]bool{}
	for _, f := range plan.Files {
		if expected[f.DestRel] || !migrationComponent.MatchString(f.DestRel) {
			return stagingError("ambiguous staging plan file")
		}
		expected[f.DestRel] = true
	}
	var total int64
	for _, f := range m.Files {
		if !expected[f.Rel] || f.Size < 0 || total > math.MaxInt64-f.Size || !migrationSHA(f.SHA256, 32) || !migrationSHA(r.SourceSHA256[f.Rel], 32) {
			return stagingError("invalid staged file size/hash/inventory")
		}
		total += f.Size
		delete(expected, f.Rel)
	}
	if len(expected) != 0 {
		return stagingError("missing staged dependency")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(raw) > 2<<20 {
		return stagingError("staging receipt exceeds size limit")
	}
	return nil
}

func (s *Store) MigrationStaging(opID string) (MigrationStagingReceipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.migrationBindingLocked(opID)
	if err != nil {
		return MigrationStagingReceipt{}, false, err
	}
	return s.migrationStagingLocked(opID, b)
}
func (s *Store) migrationStagingLocked(opID string, b MigrationBinding) (MigrationStagingReceipt, bool, error) {
	var r MigrationStagingReceipt
	var raw string
	err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id DESC LIMIT 1`, opID, MigrationStagingEvent).Scan(&raw)
	if err == sql.ErrNoRows {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if len(raw) > 2<<20 {
		return r, false, stagingError("stored staging receipt exceeds size limit")
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&r); err != nil {
		return r, false, err
	}
	canonical, err := json.Marshal(r)
	if err != nil || string(canonical) != raw {
		return r, false, stagingError("stored staging receipt is not canonical")
	}
	return r, true, r.Validate(opID, b)
}

// One immutable ready attempt per prepared operation. This is not a transfer
// success or an ownership commit. New/superseding attempts need a separate future
// protocol proving no destination definition/cutover; this method cannot rotate.
func (s *Store) RecordMigrationStaging(opID string, b MigrationBinding, r MigrationStagingReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := r.Validate(opID, b); err != nil {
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
	old, found, err := s.migrationStagingLocked(opID, b)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if found {
		previous, err := json.Marshal(old)
		if err != nil {
			return err
		}
		if string(previous) != string(raw) {
			return stagingError("sealed staging receipt cannot be replaced")
		}
		return nil
	}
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
