package store

import (
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const projectTLSProfileKey = "project_tls_profile"

// Versions up to 17 are understood by binaries that can ignore the TLS profile.
// Keep the independent project feature version under a second key once fenced.
const projectTLSProfileSchemaVersion = 18
const projectTLSBaseSchemaKey = "project_tls_base_schema"

func (s *Store) schemaUnderProjectTLSLocked(marked int) (int, error) {
	if isHostShutdownSchema(marked) {
		shutdownSchema := marked
		var other int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_meta WHERE key=?`, hostShutdownPortMarkerKey).Scan(&other); err != nil || other != 0 {
			return 0, fmt.Errorf("another recovery schema is active")
		}
		var base string
		if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownBaseSchemaKey).Scan(&base); err != nil {
			return 0, fmt.Errorf("host shutdown base schema unavailable: %w", err)
		}
		var err error
		marked, err = parseSchemaVersion(base)
		if err != nil || marked < projectSchemaVersion || (marked > projectTLSProfileSchemaVersion && marked != projectRetiredDataGCSchemaVersion) {
			return 0, fmt.Errorf("invalid host shutdown base schema")
		}
		var checkpoint string
		if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownCheckpointKey).Scan(&checkpoint); err != nil {
			return 0, fmt.Errorf("host shutdown schema requires its checkpoint: %w", err)
		}
		var intent HostShutdownCheckpoint
		if json.Unmarshal([]byte(checkpoint), &intent) != nil || !intent.valid() || intent.schemaVersion() != shutdownSchema || intent.Finished() || s.project == nil || intent.HostUUID != s.project.HostUUID || intent.Authority != s.project.Authority() {
			return 0, fmt.Errorf("invalid active host shutdown checkpoint")
		}
	} else {
		var count int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_meta WHERE key=?`, hostShutdownBaseSchemaKey).Scan(&count); err != nil || count != 0 {
			return 0, fmt.Errorf("host shutdown base schema without downgrade protection")
		}
	}
	if marked == projectPortRecoverySchemaVersion {
		base, err := s.projectPortRecoveryBaseLocked()
		if err != nil {
			return 0, err
		}
		marked = base
	} else {
		var recoveryBase int
		if err := s.db.QueryRow(`SELECT count(*) FROM schema_meta WHERE key=?`, projectPortRecoveryBaseKey).Scan(&recoveryBase); err != nil || recoveryBase != 0 {
			return 0, fmt.Errorf("project port recovery schema marker differs")

		}
	}
	var base string
	err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, projectTLSBaseSchemaKey).Scan(&base)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if marked != projectTLSProfileSchemaVersion {
		if err == nil {
			return 0, fmt.Errorf("project TLS base schema without downgrade protection")
		}
		return marked, nil
	}
	version, parseErr := parseSchemaVersion(base)
	if parseErr != nil || (version >= projectTLSProfileSchemaVersion && version != projectRetiredDataGCSchemaVersion) {
		return 0, fmt.Errorf("invalid project TLS base schema")
	}
	if _, raw, err := s.projectTLSProfileLocked(); err != nil {
		return 0, err
	} else if raw == "" {
		return 0, fmt.Errorf("project TLS schema requires a stored profile")
	}
	return version, nil
}

func (s *Store) fenceProjectTLSProfileLocked() error {
	var version string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&version); err != nil {
		return err
	}
	marked, err := parseSchemaVersion(version)
	if err != nil {
		return err
	}
	if marked == projectPortRecoverySchemaVersion {
		return fmt.Errorf("project port recovery must be resolved before changing TLS profile")
	}
	if _, err := s.schemaUnderProjectTLSLocked(marked); err != nil {
		return err
	}
	if isHostShutdownSchema(marked) {
		var base string
		if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownBaseSchemaKey).Scan(&base); err != nil || base != fmt.Sprint(projectTLSProfileSchemaVersion) {
			return fmt.Errorf("TLS profile activation during host shutdown is not permitted")
		}
		return nil
	}
	if marked == projectTLSProfileSchemaVersion {
		return nil
	}
	if _, err := s.db.Exec(`INSERT INTO schema_meta(key,value) VALUES(?,?)`, projectTLSBaseSchemaKey, version); err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version'`, projectTLSProfileSchemaVersion)
	return err
}

// ProjectTLSProfileAuditID identifies profile changes and handshake violations
// in the existing operation audit journal.
const ProjectTLSProfileAuditID = "project-tls-profile"

type projectTLSProfileState struct {
	Version           uint64              `json:"version"`
	Digest            string              `json:"sha256"`
	Mode              string              `json:"mode"`
	Allowed           []string            `json:"allowed"`
	Revoked           []string            `json:"revoked"`
	AllowedCategories map[string][]string `json:"allowed_categories,omitempty"`
	RevokedCategories map[string][]string `json:"revoked_categories,omitempty"`
}

func validCategoryList(name string, values []string) bool {
	if name == "" || strings.TrimSpace(name) != name || len(values) == 0 || !slices.IsSorted(values) {
		return false
	}
	for i, value := range values {
		if value == "" || strings.TrimSpace(value) != value || (i > 0 && value == values[i-1]) {
			return false
		}
	}
	return true
}

func validProjectTLSProfile(state projectTLSProfileState) bool {
	if state.Version == 0 || len(state.Digest) != 64 || state.Digest != strings.ToLower(state.Digest) || (state.Mode != "audit" && state.Mode != "enforce") {
		return false
	}
	_, err := hex.DecodeString(state.Digest)
	if err != nil || len(state.Allowed) == 0 || !slices.IsSorted(state.Allowed) || !slices.IsSorted(state.Revoked) {
		return false
	}
	for i, suite := range state.Allowed {
		if suite == "" || i > 0 && suite == state.Allowed[i-1] || slices.Contains(state.Revoked, suite) {
			return false
		}
	}
	for i, suite := range state.Revoked {
		if suite == "" || i > 0 && suite == state.Revoked[i-1] {
			return false
		}
	}
	for name, allowed := range state.AllowedCategories {
		if !validCategoryList(name, allowed) {
			return false
		}
		for _, value := range allowed {
			if slices.Contains(state.RevokedCategories[name], value) {
				return false
			}
		}
	}
	for name, revoked := range state.RevokedCategories {
		if !validCategoryList(name, revoked) || len(state.AllowedCategories[name]) == 0 {
			return false
		}
	}
	return true
}

func requestedProjectTLSProfile(version uint64, digest, mode string, suites []string, categories ...map[string][]string) (projectTLSProfileState, error) {
	state := projectTLSProfileState{Version: version, Digest: digest, Mode: mode, Allowed: slices.Clone(suites)}
	slices.Sort(state.Allowed)
	if len(categories) > 1 {
		return state, fmt.Errorf("multiple project TLS category sets")
	}
	if len(categories) == 1 && len(categories[0]) != 0 {
		state.AllowedCategories = make(map[string][]string, len(categories[0]))
		for name, values := range categories[0] {
			values = slices.Clone(values)
			slices.Sort(values)
			if !validCategoryList(name, values) {
				return state, fmt.Errorf("invalid project TLS category")
			}
			state.AllowedCategories[name] = values
		}
	}
	return state, nil
}

func (s *Store) projectTLSProfileLocked() (projectTLSProfileState, string, error) {
	var state projectTLSProfileState
	var raw string
	err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, projectTLSProfileKey).Scan(&raw)
	if err == sql.ErrNoRows {
		return state, "", nil
	}
	if err != nil {
		return state, "", err
	}
	if json.Unmarshal([]byte(raw), &state) != nil || !validProjectTLSProfile(state) {
		return state, "", fmt.Errorf("stored project TLS profile state is invalid")
	}
	return state, raw, nil
}

func checkProjectTLSProfile(current projectTLSProfileState, raw string, requested projectTLSProfileState) error {
	missing := requested.Version == 0 && requested.Digest == "" && requested.Mode == "" && len(requested.Allowed) == 0 && len(requested.AllowedCategories) == 0
	if !missing && !validProjectTLSProfile(requested) {
		return fmt.Errorf("invalid project TLS profile state")
	}
	if raw != "" && (missing || requested.Version < current.Version ||
		requested.Version == current.Version && (requested.Digest != current.Digest || requested.Mode != current.Mode || !slices.Equal(requested.Allowed, current.Allowed) || !maps.EqualFunc(requested.AllowedCategories, current.AllowedCategories, slices.Equal)) ||
		current.Mode == "enforce" && requested.Mode != "enforce") {
		return fmt.Errorf("project TLS profile rollback or conflicting version")
	}
	for _, suite := range requested.Allowed {
		if slices.Contains(current.Revoked, suite) {
			return fmt.Errorf("project TLS profile attempts to restore a revoked suite")
		}
	}
	for name := range current.AllowedCategories {
		if len(requested.AllowedCategories[name]) == 0 {
			return fmt.Errorf("project TLS category cannot be removed")
		}
	}
	for name, allowed := range requested.AllowedCategories {
		for _, value := range allowed {
			if slices.Contains(current.RevokedCategories[name], value) {
				return fmt.Errorf("project TLS profile attempts to restore a revoked category algorithm")
			}
		}
	}
	return nil
}

// CheckProjectTLSProfile validates the requested generation without writing.
func (s *Store) CheckProjectTLSProfile(version uint64, digest, mode string, suites []string, categories ...map[string][]string) error {
	requested, err := requestedProjectTLSProfile(version, digest, mode, suites, categories...)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, raw, err := s.projectTLSProfileLocked()
	if err != nil {
		return err
	}
	return checkProjectTLSProfile(current, raw, requested)
}

// ProjectTLSProfileActive reports whether the exact requested profile was
// committed previously. It does not activate a new generation.
func (s *Store) ProjectTLSProfileActive(version uint64, digest, mode string, suites []string, categories ...map[string][]string) (bool, error) {
	requested, err := requestedProjectTLSProfile(version, digest, mode, suites, categories...)
	if err != nil || !validProjectTLSProfile(requested) {
		return false, fmt.Errorf("invalid project TLS profile state")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, raw, err := s.projectTLSProfileLocked()
	if err != nil {
		return false, err
	}
	if err := checkProjectTLSProfile(current, raw, requested); err != nil {
		return false, err
	}
	return raw != "" && current.Version == requested.Version, nil
}

// ActivateProjectTLSProfile records the current profile before listeners start.
// A missing configuration is accepted only until a profile has been activated.
// Exact replays are idempotent. Versions cannot decrease or be reused with
// different contents, and enforce cannot be downgraded to audit.
func (s *Store) ActivateProjectTLSProfile(version uint64, digest, mode string, suites []string, categories ...map[string][]string) error {
	requested, err := requestedProjectTLSProfile(version, digest, mode, suites, categories...)
	if err != nil {
		return err
	}
	missing := version == 0 && digest == "" && mode == "" && len(suites) == 0 && len(requested.AllowedCategories) == 0
	if !missing && !validProjectTLSProfile(requested) {
		return fmt.Errorf("invalid project TLS profile state")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if missing {
		current, raw, err := s.projectTLSProfileLocked()
		if err != nil {
			return err
		}
		return checkProjectTLSProfile(current, raw, requested)
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	current, raw, err := s.projectTLSProfileLocked()
	if err != nil {
		return err
	}
	if err := checkProjectTLSProfile(current, raw, requested); err != nil {
		return err
	}
	if version == current.Version {
		var marked int
		if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&marked); err != nil {
			return err
		}
		if marked == projectPortRecoverySchemaVersion {
			base, err := s.projectPortRecoveryBaseLocked()
			if err != nil || base != projectTLSProfileSchemaVersion {
				return fmt.Errorf("project port recovery TLS schema differs")
			}
			return s.sgCommitLocked()
		}
		// A profile written by a pre-fence build needs protection even on replay.
		if err := s.fenceProjectTLSProfileLocked(); err != nil {
			return err
		}
		return s.sgCommitLocked()
	}
	var schema int
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&schema); err != nil {
		return err
	}
	if isHostShutdownSchema(schema) {
		return fmt.Errorf("TLS profile change during host shutdown is not permitted")
	}
	requested.Revoked = slices.Clone(current.Revoked)
	for _, suite := range current.Allowed {
		if !slices.Contains(requested.Allowed, suite) {
			requested.Revoked = append(requested.Revoked, suite)
		}
	}
	slices.Sort(requested.Revoked)
	requested.RevokedCategories = make(map[string][]string, len(current.RevokedCategories))
	for name, values := range current.RevokedCategories {
		requested.RevokedCategories[name] = slices.Clone(values)
	}
	for name, old := range current.AllowedCategories {
		for _, value := range old {
			if !slices.Contains(requested.AllowedCategories[name], value) {
				requested.RevokedCategories[name] = append(requested.RevokedCategories[name], value)
			}
		}
		if len(requested.RevokedCategories[name]) != 0 {
			slices.Sort(requested.RevokedCategories[name])
		}
	}
	encoded, err := json.Marshal(requested)
	if err != nil {
		return err
	}
	if raw == "" {
		_, err = s.db.Exec(`INSERT INTO schema_meta(key, value) VALUES (?, ?)`, projectTLSProfileKey, string(encoded))
	} else {
		var result sql.Result
		result, err = s.db.Exec(`UPDATE schema_meta SET value=? WHERE key=? AND value=?`, string(encoded), projectTLSProfileKey, raw)
		if err == nil {
			var changed int64
			changed, err = result.RowsAffected()
			if err == nil && changed != 1 {
				err = fmt.Errorf("project TLS profile compare-and-swap failed")
			}
		}
	}
	if err != nil {
		return err
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`,
		ProjectTLSProfileAuditID, "project_tls_profile_activated", string(encoded), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err := s.fenceProjectTLSProfileLocked(); err != nil {
		return err
	}
	return s.sgCommitLocked()
}

// AuditProjectTLSViolation records a disallowed negotiated suite. The
// generation check prevents an old listener from reporting against a newer
// activated profile.
func (s *Store) AuditProjectTLSViolation(version uint64, suite uint16) error {
	if version == 0 || suite == 0 {
		return fmt.Errorf("invalid project TLS violation")
	}
	payload := struct {
		Version uint64 `json:"version"`
		Suite   uint16 `json:"suite"`
	}{version, suite}
	return s.auditProjectTLSViolation(version, "project_tls_profile_violation", payload)
}

// AuditProjectTLSCertificateViolation records only the stable algorithm name,
// never certificate contents or identity. Unknown algorithms are aggregated.
func (s *Store) AuditProjectTLSCertificateViolation(version uint64, algorithm string) error {
	valid := algorithm == "unknown"
	for _, signature := range []x509.SignatureAlgorithm{
		x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA,
		x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.DSAWithSHA1, x509.DSAWithSHA256, x509.ECDSAWithSHA1,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.PureEd25519,
	} {
		if algorithm == signature.String() {
			valid = true
			break
		}
	}
	if version == 0 || !valid {
		return fmt.Errorf("invalid project TLS certificate violation")
	}
	payload := struct {
		Version   uint64 `json:"version"`
		Algorithm string `json:"algorithm"`
	}{version, algorithm}
	return s.auditProjectTLSViolation(version, "project_tls_certificate_violation", payload)
}

func (s *Store) auditProjectTLSViolation(version uint64, event string, payload any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	current, raw, err := s.projectTLSProfileLocked()
	if err != nil {
		return err
	}
	if raw == "" || current.Version != version {
		return fmt.Errorf("project TLS profile is no longer active")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`,
		ProjectTLSProfileAuditID, event, string(encoded), float64(time.Now().UnixNano())/1e9)
	if err != nil {
		return err
	}
	if _, err = s.db.Exec(`COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}
