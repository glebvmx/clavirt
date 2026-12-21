package store

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
)

// Retained intents count even when aborted/resolved: an older writer cannot
// interpret their ownership, kernel state or recovery obligations. No side DB.
func (s *Store) hasSecurityGroupHistoryLocked() (bool, error) {
	for _, probe := range []struct{ table, where string }{
		{"operations", "op_type IN ('security_group','security_group_link','ip_reservation')"},
		{"operation_audit", "event GLOB 'security_group_*' OR event GLOB 'sg_link_*' OR event='ip_reservation'"},
	} {
		var count int
		if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, probe.table).Scan(&count); err != nil {
			return false, err
		}
		if count == 0 {
			continue
		}
		if err := s.db.QueryRow("SELECT count(*) FROM " + probe.table + " WHERE " + probe.where).Scan(&count); err != nil {
			return false, err
		}
		if count != 0 {
			return true, nil
		}
	}
	return false, nil
}

// Called inside the SAME admission transaction as the first intent/receipt.
// Failed admission/commit rolls back the marker too. Open promotes retained
// schema2 feature journals before returning a writer; it never lowers schema3/4.
func (s *Store) fenceSecurityGroupSchemaLocked() error {
	var raw string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&raw); err != nil {
		return err
	}
	version, err := parseSchemaVersion(raw)
	if err != nil || (version != domain.SchemaVersion && version != domain.SecurityGroupSchemaVersion && version != domain.LiveMigrationSchemaVersion) {
		return sgError(domain.CodeUnknownState, "unsupported schema for SG/IPAM admission")
	}
	if version == domain.LiveMigrationSchemaVersion {
		return nil
	} // Never lower a stronger feature fence.
	_, err = s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version'`, fmt.Sprint(domain.SecurityGroupSchemaVersion))
	return err
}
