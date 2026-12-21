package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

const G4ProjectTLSDigest = "34ec3de2758d7af8ae8cb5031e0e270c1c69ced0c807cecda5ea95224e840dff"
const G5ProjectTLSDigest = "0d849e5d617ae6a7e67097a68818d7434fe023f03d7c294c42b3d678b3ead9c5"

// InspectG4G5Adoption reads a consistent project snapshot without opening a
// writable Store, migrating the schema, or changing any profile. Activation
// remains the live owner's existing fenced transaction.
func InspectG4G5Adoption(path, authority string, quiescent bool) (uint64, error) {
	if err := fssecure.RequireOwnerOnly(path); err != nil {
		return 0, err
	}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var raw string
	read := func(key string) error {
		return tx.QueryRow("SELECT value FROM schema_meta WHERE key=?", key).Scan(&raw)
	}
	if err := read("project_policy"); err != nil {
		return 0, err
	}
	// The journal gateway routes VM traffic. The PKI caller verifies the
	// separate API listener IP against the pinned legacy certificate.
	var policy ProjectPolicy
	if json.Unmarshal([]byte(raw), &policy) != nil || policy.ValidateJournal(path) != nil || policy.Authority() != authority {
		return 0, fmt.Errorf("project adoption authority differs")
	}
	if err := read("schema_version"); err != nil {
		return 0, err
	}
	marked, err := parseSchemaVersion(raw)
	if err != nil {
		return 0, err
	}
	if err := read(projectTLSBaseSchemaKey); err != nil {
		return 0, err
	}
	if base, err := parseSchemaVersion(raw); err != nil || (base >= projectTLSProfileSchemaVersion && base != projectRetiredDataGCSchemaVersion) {
		return 0, fmt.Errorf("invalid TLS base schema")
	}
	if err := read(projectTLSProfileKey); err != nil {
		return 0, err
	}
	var current projectTLSProfileState
	if json.Unmarshal([]byte(raw), &current) != nil || !validProjectTLSProfile(current) {
		return 0, fmt.Errorf("invalid stored TLS profile")
	}
	suites := []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}
	categories := map[string][]string{"key_exchange_groups": {"X25519MLKEM768"}, "local_signature_schemes": {"mldsa65"}, "certificate_signature_algorithms": {"ML-DSA-65"}}
	target, err := requestedProjectTLSProfile(5, G5ProjectTLSDigest, "enforce", suites, categories)
	if err != nil {
		return 0, err
	}
	// Migration commands require the ordinary fenced schema. Runtime
	// readback of already committed G5 may encounter a recovery wrapper;
	// the owner's unchanged Store open validates its full recovery fence.
	if marked != projectTLSProfileSchemaVersion && (quiescent || current.Version != 5 || (!isHostShutdownSchema(marked) && marked != projectPortRecoverySchemaVersion)) {
		return 0, fmt.Errorf("adoption requires the fenced TLS schema")
	}
	switch current.Version {
	case 4:
		g4 := maps.Clone(categories)
		g4["local_signature_schemes"] = []string{"ecdsa_secp256r1_sha256"}
		g4["certificate_signature_algorithms"] = []string{"ECDSA-SHA256"}
		want, err := requestedProjectTLSProfile(4, G4ProjectTLSDigest, "enforce", suites, g4)
		if err != nil || checkProjectTLSProfile(current, raw, want) != nil {
			return 0, fmt.Errorf("exact G4 journal required")
		}
	case 5:
		// A committed G5 must contain the G4 signature revocations.
		if !slices.Contains(current.RevokedCategories["local_signature_schemes"], "ecdsa_secp256r1_sha256") || !slices.Contains(current.RevokedCategories["certificate_signature_algorithms"], "ECDSA-SHA256") {
			return 0, fmt.Errorf("missing G4 signature revocation")
		}
	default:
		return 0, fmt.Errorf("expected G4 or committed G5")
	}
	if err := checkProjectTLSProfile(current, raw, target); err != nil {
		return 0, err
	}
	if quiescent {
		var count int
		if err := tx.QueryRow("SELECT count(*) FROM operations WHERE status IN ('pending','running','blocked')").Scan(&count); err != nil || count != 0 {
			return 0, fmt.Errorf("project journal must be quiescent before adoption")
		}
	}
	return current.Version, nil
}
