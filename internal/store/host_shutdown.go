package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

const hostShutdownCheckpointKey = "host_shutdown_checkpoint"
const hostShutdownBaseSchemaKey = "host_shutdown_base_schema"
const hostShutdownLegacySchemaVersion = 20
const hostShutdownSchemaVersion = 21
const hostShutdownPortMarkerKey = "project_port_recovery_base_schema"

// HostShutdownCheckpoint records the complete VM inventory before any stop.
// The journal owns this record until the original shutdown is reconciled.
type HostShutdownCheckpoint struct {
	BootID          string                           `json:"boot_id"`
	AttemptID       string                           `json:"attempt_id,omitempty"`
	HostUUID        string                           `json:"host_uuid"`
	Authority       string                           `json:"authority"`
	CompletedBootID string                           `json:"completed_boot_id,omitempty"`
	AbortedBootID   string                           `json:"aborted_boot_id,omitempty"`
	VMs             []domain.VmRecord                `json:"vms"`
	Proofs          []domain.HostShutdownDomainProof `json:"proofs"`
	Dependencies    map[string][]string              `json:"dependencies"`
}

func (c HostShutdownCheckpoint) Finished() bool {
	return c.CompletedBootID != "" || c.AbortedBootID != ""
}

// OperationScope preserves operation identities for older checkpoints while
// giving every new shutdown attempt its own stable token namespace.
func (c HostShutdownCheckpoint) OperationScope() string {
	if c.AttemptID == "" {
		return c.BootID
	}
	return c.BootID + "\x00" + c.AttemptID
}

func (c HostShutdownCheckpoint) schemaVersion() int {
	if c.AttemptID == "" {
		return hostShutdownLegacySchemaVersion
	}
	return hostShutdownSchemaVersion
}

func isHostShutdownSchema(version int) bool {
	return version == hostShutdownLegacySchemaVersion || version == hostShutdownSchemaVersion
}

func (c HostShutdownCheckpoint) valid() bool {
	if c.BootID == "" || c.HostUUID == "" || c.Authority == "" || c.CompletedBootID == c.BootID {
		return false
	}
	if c.AbortedBootID != "" && (c.AbortedBootID != c.BootID || c.CompletedBootID != "" || c.AttemptID == "") {
		return false
	}
	if c.AttemptID != "" {
		if len(c.AttemptID) != 32 {
			return false
		}
		if _, err := hex.DecodeString(c.AttemptID); err != nil || strings.ToLower(c.AttemptID) != c.AttemptID {
			return false
		}
	}
	ids := make(map[string]bool, len(c.VMs))
	previousName, previousID := "", ""
	proofIndex := 0
	for _, vm := range c.VMs {
		if vm.VmID == "" || ids[vm.VmID] || vm.Name == "" || strings.Compare(previousName, vm.Name) > 0 || previousName == vm.Name && strings.Compare(previousID, vm.VmID) >= 0 || vm.Version < 1 {
			return false
		}
		switch vm.State {
		case domain.VmActive, domain.VmStopped, domain.VmQuarantined:
			if vm.LibvirtUUID == "" {
				return false
			}
			if proofIndex >= len(c.Proofs) || c.Proofs[proofIndex].BootID != c.BootID || !validHostShutdownProof(vm, c.Proofs[proofIndex]) {
				return false
			}
			proofIndex++
		case domain.VmDestroyed:
		default:
			return false
		}
		ids[vm.VmID] = true
		previousName, previousID = vm.Name, vm.VmID
	}
	if proofIndex != len(c.Proofs) {
		return false
	}
	_, err := domain.OrderHostShutdownVMs(c.VMs, c.Dependencies)
	return err == nil
}

func validHostShutdownProof(vm domain.VmRecord, proof domain.HostShutdownDomainProof) bool {
	if proof.VMID != vm.VmID || proof.UUID != vm.LibvirtUUID || len(proof.XMLSHA256) != 64 {
		return false
	}
	if _, err := hex.DecodeString(proof.XMLSHA256); err != nil {
		return false
	}
	if vm.State == domain.VmActive && vm.SubnetID != "" && proof.Tap == "" {
		return false
	}
	protected := make(map[string]string)
	for _, volume := range vm.Volumes {
		if policy.IsRetirementData(volume.Kind) || volume.DataProtected {
			if volume.VolumeID == "" || volume.Path == "" {
				return false
			}
			protected[volume.VolumeID] = volume.Path
		}
	}
	if len(protected) != len(proof.Protected) {
		return false
	}
	for _, item := range proof.Protected {
		if item.Inode == 0 || protected[item.VolumeID] != item.Path {
			return false
		}
		delete(protected, item.VolumeID)
	}
	return len(protected) == 0
}

// LoadHostShutdown reads the original checkpoint without admitting any work.
func (s *Store) LoadHostShutdown() (HostShutdownCheckpoint, bool, error) {
	var result HostShutdownCheckpoint
	if s.project == nil {
		return result, false, fmt.Errorf("host shutdown requires a project journal")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var raw string
	err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownCheckpointKey).Scan(&raw)
	if err == sql.ErrNoRows {
		return result, false, nil
	}
	if err != nil {
		return result, false, err
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		return HostShutdownCheckpoint{}, false, fmt.Errorf("invalid host shutdown checkpoint: %w", err)
	}
	if !result.valid() || result.HostUUID != s.project.HostUUID || result.Authority != s.project.Authority() {
		return HostShutdownCheckpoint{}, false, fmt.Errorf("host shutdown checkpoint authority differs")
	}
	return result, true, nil
}

// PrepareHostShutdown snapshots a quiescent project atomically. A caller must
// close admission, wait for in-flight work, and verify the native state of
// every VM's native state before passing the complete ordered snapshot.
func (s *Store) PrepareHostShutdown(bootID, hostUUID string, observed []domain.VmRecord, proofs []domain.HostShutdownDomainProof, dependencies map[string][]string) (HostShutdownCheckpoint, error) {
	var result HostShutdownCheckpoint
	if s.project == nil || bootID == "" || hostUUID == "" || s.project.HostUUID != hostUUID {
		return result, fmt.Errorf("host shutdown authority differs")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return result, err
	}
	defer s.db.Exec(`ROLLBACK`)
	var schemaRaw string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&schemaRaw); err != nil {
		return result, err
	}
	schema, err := parseSchemaVersion(schemaRaw)
	if err != nil || schema < projectSchemaVersion || (schema > projectTLSProfileSchemaVersion && schema != projectRetiredDataGCSchemaVersion) {
		return result, fmt.Errorf("host shutdown requires an unclaimed project schema")
	}
	var otherIntent int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_meta WHERE key IN (?,?)`, hostShutdownBaseSchemaKey, hostShutdownPortMarkerKey).Scan(&otherIntent); err != nil || otherIntent != 0 {
		return result, fmt.Errorf("another recovery schema is active")
	}
	var previous string
	err = s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownCheckpointKey).Scan(&previous)
	if err == nil {
		var old HostShutdownCheckpoint
		if json.Unmarshal([]byte(previous), &old) != nil || !old.valid() || !old.Finished() || (old.BootID == bootID && old.AbortedBootID != bootID) || old.HostUUID != hostUUID || old.Authority != s.project.Authority() {
			return result, fmt.Errorf("existing host shutdown checkpoint requires reconciliation")
		}
		archiveID := sha256.Sum256([]byte(old.OperationScope()))
		archiveKey := fmt.Sprintf("host_shutdown_archive:%x", archiveID)
		if _, err := s.db.Exec(`INSERT INTO schema_meta(key,value) VALUES (?,?)`, archiveKey, previous); err != nil {
			return result, fmt.Errorf("archive prior host shutdown checkpoint: %w", err)
		}
	}
	if err != nil && err != sql.ErrNoRows {
		return result, err
	}
	var pending int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE status IN ('pending','running','blocked')`).Scan(&pending); err != nil {
		return result, err
	}
	if pending != 0 {
		return result, fmt.Errorf("unfinished operations prevent host shutdown checkpoint")
	}
	var fenced int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vms WHERE fencing_op_id IS NOT NULL AND fencing_op_id != ''`).Scan(&fenced); err != nil {
		return result, err
	}
	if fenced != 0 {
		return result, fmt.Errorf("fenced VMs prevent host shutdown checkpoint")
	}
	rows, err := s.db.Query(`SELECT vm_id, name, state, data_protected, ip, active_generation_id, version,
       quarantine_started_at, reserved_name, reserved_ip, payload FROM vms ORDER BY name, vm_id`)
	if err != nil {
		return result, err
	}
	var attempt [16]byte
	if _, err := rand.Read(attempt[:]); err != nil {
		return HostShutdownCheckpoint{}, fmt.Errorf("host shutdown attempt identity unavailable: %w", err)
	}
	result = HostShutdownCheckpoint{BootID: bootID, AttemptID: hex.EncodeToString(attempt[:]), HostUUID: hostUUID, Authority: s.project.Authority(), Proofs: proofs, Dependencies: dependencies}
	for rows.Next() {
		vm, err := scanVM(rows)
		if err != nil {
			rows.Close()
			return HostShutdownCheckpoint{}, err
		}
		if vm.VmID == "" || vm.Name == "" || (vm.State != domain.VmDestroyed && vm.LibvirtUUID == "") || vm.Version < 1 {
			rows.Close()
			return HostShutdownCheckpoint{}, fmt.Errorf("VM has incomplete shutdown identity")
		}
		result.VMs = append(result.VMs, vm)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return HostShutdownCheckpoint{}, err
	}
	if err := rows.Close(); err != nil {
		return HostShutdownCheckpoint{}, err
	}
	if !result.valid() {
		return HostShutdownCheckpoint{}, fmt.Errorf("invalid VM inventory for host shutdown")
	}
	if len(result.VMs) != len(observed) {
		return HostShutdownCheckpoint{}, fmt.Errorf("VM set changed before checkpoint")
	}
	for i := range result.VMs {
		if !reflect.DeepEqual(result.VMs[i], observed[i]) {
			return HostShutdownCheckpoint{}, fmt.Errorf("VM snapshot changed before checkpoint")
		}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return HostShutdownCheckpoint{}, err
	}
	if _, err := s.db.Exec(`INSERT INTO schema_meta(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, hostShutdownCheckpointKey, string(raw)); err != nil {
		return HostShutdownCheckpoint{}, err
	}
	if _, err := s.db.Exec(`INSERT INTO schema_meta(key,value) SELECT ?,value FROM schema_meta WHERE key='schema_version'`, hostShutdownBaseSchemaKey); err != nil {
		return HostShutdownCheckpoint{}, err
	}
	if _, err := s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version'`, hostShutdownSchemaVersion); err != nil {
		return HostShutdownCheckpoint{}, err
	}
	if err := s.sgCommitLocked(); err != nil {
		return HostShutdownCheckpoint{}, err
	}
	return result, nil
}

// AbandonUntouchedHostShutdown releases the checkpoint fence only when no
// power operation was created and the original inventory is still exact.
func (s *Store) AbandonUntouchedHostShutdown(checkpoint HostShutdownCheckpoint, bootID string) error {
	if s.project == nil || !checkpoint.valid() || checkpoint.Finished() || checkpoint.AttemptID == "" ||
		bootID == "" || checkpoint.BootID != bootID || checkpoint.HostUUID != s.project.HostUUID || checkpoint.Authority != s.project.Authority() {
		return fmt.Errorf("untouched host shutdown authority differs")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	var raw, schema string
	expected, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownCheckpointKey).Scan(&raw); err != nil || raw != string(expected) {
		return fmt.Errorf("host shutdown checkpoint changed")
	}
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&schema); err != nil || schema != fmt.Sprint(hostShutdownSchemaVersion) {
		return fmt.Errorf("host shutdown schema fence changed")
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vms`).Scan(&count); err != nil || count != len(checkpoint.VMs) {
		return fmt.Errorf("VM inventory changed before shutdown abandonment")
	}
	for _, before := range checkpoint.VMs {
		current, err := s.getVMLocked(before.VmID)
		if err != nil || !reflect.DeepEqual(current, before) {
			return fmt.Errorf("VM %s changed before shutdown abandonment", before.VmID)
		}
		for _, phase := range []string{"stop", "observe", "start"} {
			token := domain.HostShutdownOperationToken(checkpoint.Authority, checkpoint.OperationScope(), before.VmID, phase)
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE client_token=?`, token).Scan(&count); err != nil || count != 0 {
				return fmt.Errorf("VM %s has an original shutdown operation", before.VmID)
			}
		}
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE status IN ('pending','running','blocked')`).Scan(&count); err != nil || count != 0 {
		return fmt.Errorf("unfinished operations prevent shutdown abandonment")
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vms WHERE fencing_op_id IS NOT NULL AND fencing_op_id != ''`).Scan(&count); err != nil || count != 0 {
		return fmt.Errorf("fenced VMs prevent shutdown abandonment")
	}
	checkpoint.AbortedBootID = bootID
	updated, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE schema_meta SET value=? WHERE key=?`, string(updated), hostShutdownCheckpointKey); err != nil {
		return err
	}
	var base string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownBaseSchemaKey).Scan(&base); err != nil {
		return fmt.Errorf("host shutdown base schema unavailable: %w", err)
	}
	result, err := s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version' AND value=?`, base, fmt.Sprint(hostShutdownSchemaVersion))
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return fmt.Errorf("host shutdown schema fence changed")
	}
	if _, err := s.db.Exec(`DELETE FROM schema_meta WHERE key=?`, hostShutdownBaseSchemaKey); err != nil {
		return err
	}
	return s.sgCommitLocked()
}

// CompleteHostShutdown retains the original checkpoint and marks its verified
// recovery. The caller must keep admission closed while validating native VMs.
func (s *Store) CompleteHostShutdown(checkpoint HostShutdownCheckpoint, bootID string) error {
	if s.project == nil || bootID == "" || checkpoint.BootID == bootID || checkpoint.AbortedBootID != "" || checkpoint.HostUUID != s.project.HostUUID || checkpoint.Authority != s.project.Authority() {
		return fmt.Errorf("host shutdown completion authority differs")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	var raw string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownCheckpointKey).Scan(&raw); err != nil {
		return err
	}
	original, err := json.Marshal(checkpoint)
	if err != nil || raw != string(original) {
		return fmt.Errorf("host shutdown checkpoint changed before completion")
	}
	if checkpoint.CompletedBootID != "" {
		if checkpoint.CompletedBootID == bootID {
			return nil
		}
		return fmt.Errorf("host shutdown already completed on another boot")
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vms`).Scan(&count); err != nil || count != len(checkpoint.VMs) {
		return fmt.Errorf("VM inventory changed before shutdown completion")
	}
	for _, before := range checkpoint.VMs {
		current, err := s.getVMLocked(before.VmID)
		if err != nil {
			return err
		}
		expected := before
		if before.State == domain.VmActive {
			expected.Version += 2
		}
		if !reflect.DeepEqual(current, expected) {
			return fmt.Errorf("VM %s changed before shutdown completion", before.VmID)
		}
	}
	var outstanding int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE status IN ('pending','running','blocked')`).Scan(&outstanding); err != nil {
		return err
	}
	if outstanding != 0 {
		return fmt.Errorf("unfinished operations prevent shutdown completion")
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vms WHERE fencing_op_id IS NOT NULL AND fencing_op_id != ''`).Scan(&outstanding); err != nil || outstanding != 0 {
		return fmt.Errorf("fenced VMs prevent shutdown completion")
	}
	checkpoint.CompletedBootID = bootID
	updated, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE schema_meta SET value=? WHERE key=?`, string(updated), hostShutdownCheckpointKey); err != nil {
		return err
	}
	var base string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownBaseSchemaKey).Scan(&base); err != nil {
		return fmt.Errorf("host shutdown base schema unavailable: %w", err)
	}
	result, err := s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version' AND value=?`, base, fmt.Sprint(checkpoint.schemaVersion()))
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return fmt.Errorf("host shutdown schema fence changed")
	}
	if _, err := s.db.Exec(`DELETE FROM schema_meta WHERE key=?`, hostShutdownBaseSchemaKey); err != nil {
		return err
	}
	return s.sgCommitLocked()
}
