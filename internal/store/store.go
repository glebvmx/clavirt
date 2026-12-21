// Package store is the G3 SQLite repository (independent DBs only; not a live writer).
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/vpc"

	_ "modernc.org/sqlite"
)

type Store struct {
	albPeers []vpc.ALBPeer
	project  *ProjectPolicy
	mu       sync.Mutex
	path     string
	db       *sql.DB
	// FailNextCommit is a test hook: next COMMIT after a mutating step returns this error
	// and rolls back (deterministic mid-transaction failure).
	FailNextCommit error
}

func Open(path string) (*Store, error) { return open(path, nil) }

func open(path string, project *ProjectPolicy) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// Private primary DB file: create/harden via O_NOFOLLOW FD (see fssecure).
	// SQLite then opens `path` again — parent dir must be trusted. Sidecars
	// (-wal/-shm/-journal) are not covered by the primary-file check.
	if err := fssecure.EnsurePrivateDBFile(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// One writer connection; matches Python check_same_thread=False + lock discipline for tests.
	db.SetMaxOpenConns(1)
	s := &Store{path: path, db: db, project: project}
	// Connection-local only (does not mutate on-disk schema). Needed before any write path.
	if _, err := db.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Schema version preflight BEFORE any DDL. Unknown/unsupported DB must stay unchanged.
	if err := s.projectPopulationPreflight(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.preflightSchemaVersion(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA foreign_keys=ON`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrateCompatible(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.bindProject(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// parseSchemaVersion accepts only a whole-string integer (rejects "1junk").
func parseSchemaVersion(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) schemaMetaExists() (bool, error) {
	var name string
	err := s.db.QueryRow(
		`SELECT name FROM sqlite_master WHERE type='table' AND name='schema_meta'`,
	).Scan(&name)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return name == "schema_meta", nil
}

func (s *Store) preflightSchemaVersion() error {
	network, err := s.hasProjectNetworkHistoryLocked()
	if err != nil {
		return err
	}
	live, err := s.hasLiveMigrationHistoryLocked()
	if err != nil {
		return err
	}

	var projectHistory int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='project_actor_audit'`).Scan(&projectHistory); err != nil {
		return err
	}
	if s.project != nil {
		feature, err := s.hasSecurityGroupHistoryLocked()
		if err != nil {
			return err
		}
		if live || feature {
			return sgError(domain.CodeUnknownState, "project scope cannot adopt SG/migration feature history")
		}
	}
	exists, err := s.schemaMetaExists()
	if err != nil {
		return err
	}
	if !exists {
		if projectHistory != 0 || network {
			return sgError(domain.CodeUnknownState, "project history without schema marker; refuse open")
		}
		if live {
			return sgError(domain.CodeUnknownState, "live migration history without schema marker; refuse open")
		}
		feature, err := s.hasSecurityGroupHistoryLocked()
		if err != nil {
			return err
		}
		if feature {
			return sgError(domain.CodeUnknownState, "SG/IPAM history without schema marker; refuse open")
		}
		// Fresh or legacy-without-meta: no version row yet; DDL allowed in migrateCompatible.
		return nil
	}
	var value string
	err = s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&value)
	if err == sql.ErrNoRows {
		// Table exists but no version key — treat as unreadable / refuse (no DDL).
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "schema_version missing in schema_meta; refuse open",
		}
	}
	if err != nil {
		return err
	}
	found, err := parseSchemaVersion(value)
	if err != nil {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "schema_version unreadable; refuse open",
			Details: map[string]any{"value": value},
		}
	}
	found, err = s.schemaUnderProjectTLSLocked(found)
	if err != nil {
		return err
	}
	if err := s.projectPreflight(found); err != nil {
		return err
	}
	if isProjectSchema(found) {
		found, err = s.projectBaseSchemaLocked(found)
		if err != nil {
			return err
		}
	}
	if network != (found >= projectNetworkSchemaVersion && isProjectSchema(found)) {
		return sgError(domain.CodeUnknownState, "project network history/schema fence mismatch")
	}
	if network {
		vpcPolicy, err := s.hasProjectVPCPolicyHistoryLocked()
		if err != nil {
			return err
		}
		if found < projectVPCRecoverySchemaVersion && vpcPolicy != (found == projectVPCPolicySchemaVersion) {
			return sgError(domain.CodeUnknownState, "project VPC policy history/schema fence mismatch")
		}
		var definitions int
		if err := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE event=?`, projectSubnetDefinitionEvent).Scan(&definitions); err != nil {
			return err
		}
		if found < projectALBSchemaVersion && (definitions != 0) != (found == projectVPCRecoverySchemaVersion) {
			return sgError(domain.CodeUnknownState, "project subnet definition history/schema fence mismatch")
		}
		albs, err := s.hasProjectALBHistoryLocked()
		if err != nil {
			return err
		}
		if found <= projectALBSchemaVersion && albs != (found == projectALBSchemaVersion) {
			return sgError(domain.CodeUnknownState, "project ALB history/schema fence mismatch")
		}
		postgres, err := s.hasProjectPostgreSQLHistoryLocked()
		if err != nil {
			return err
		}
		if found < projectManagedPostgreSQLSchemaVersion && postgres != (found >= projectPostgreSQLSchemaVersion && isProjectSchema(found)) {
			return sgError(domain.CodeUnknownState, "project PostgreSQL history/schema fence mismatch")
		}
		var managedPostgreSQL int
		if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=?`, OpProjectManagedPostgreSQL).Scan(&managedPostgreSQL); err != nil {
			return err
		}
		if (managedPostgreSQL != 0) != (found >= projectManagedPostgreSQLSchemaVersion) {
			return sgError(domain.CodeUnknownState, "managed PostgreSQL history/schema fence mismatch")
		}
		var managedChildren int
		if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type=? AND
(json_type(payload,'$.postgresql.user')='object' OR json_type(payload,'$.postgresql.database')='object')`,
			OpProjectNetwork).Scan(&managedChildren); err != nil {
			return err
		}
		if (managedChildren != 0) != (found == projectManagedPostgreSQLChildrenSchemaVersion) {
			return sgError(domain.CodeUnknownState, "managed PostgreSQL child history/schema fence mismatch")
		}
	}
	if isProjectSchema(found) && s.project != nil {
		if live {
			return sgError(domain.CodeUnknownState, "project journal cannot contain migration authority")
		}
		return nil
	}
	if found > domain.LiveMigrationSchemaVersion || found < domain.MinSchemaVersion {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "unsupported schema_version; refuse open",
			Details: map[string]any{"found": found, "supported": domain.LiveMigrationSchemaVersion, "ordinary": domain.SchemaVersion},
		}
	}
	if live != (found == domain.LiveMigrationSchemaVersion) {
		return sgError(domain.CodeUnknownState, "live migration history/schema fence mismatch; refuse open")
	}
	if found == domain.SecurityGroupSchemaVersion {
		feature, err := s.hasSecurityGroupHistoryLocked()
		if err != nil {
			return err
		}
		if !feature {
			return sgError(domain.CodeUnknownState, "SG schema marker without feature history; refuse open")
		}
	}
	return nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Close()
}

func (s *Store) Path() string { return s.path }

// migrateCompatible runs only after preflightSchemaVersion passed (or fresh DB).
func (s *Store) migrateCompatible() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS vms (
  vm_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  state TEXT NOT NULL,
  data_protected INTEGER NOT NULL DEFAULT 0,
  ip TEXT,
  active_generation_id TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  quarantine_started_at REAL,
  reserved_name TEXT,
  reserved_ip TEXT,
  payload TEXT NOT NULL,
  fencing_op_id TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_name_active
  ON vms(name) WHERE state != 'destroyed';
CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_ip_active
  ON vms(ip) WHERE ip IS NOT NULL AND state != 'destroyed';
CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_reserved_name
  ON vms(reserved_name) WHERE reserved_name IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_reserved_ip
  ON vms(reserved_ip) WHERE reserved_ip IS NOT NULL;
CREATE TABLE IF NOT EXISTS operations (
  operation_id TEXT PRIMARY KEY,
  op_type TEXT NOT NULL,
  vm_id TEXT,
  status TEXT NOT NULL,
  stage TEXT NOT NULL,
  error_code TEXT,
  error_message TEXT,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  expected_vm_version INTEGER,
  payload TEXT NOT NULL DEFAULT '{}',
  client_token TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_operations_client_token
  ON operations(client_token) WHERE client_token IS NOT NULL;
CREATE TABLE IF NOT EXISTS operation_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  operation_id TEXT NOT NULL,
  event TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS schema_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`)
	if err != nil {
		return err
	}
	if err := s.ensureColumn("vms", "fencing_op_id", "TEXT"); err != nil {
		return err
	}
	if _, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS operation_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  operation_id TEXT NOT NULL,
  event TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at REAL NOT NULL
)`); err != nil {
		return err
	}
	_, err = s.db.Exec(`
CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_ip_active
  ON vms(ip) WHERE ip IS NOT NULL AND state != 'destroyed';
CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_reserved_name
  ON vms(reserved_name) WHERE reserved_name IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_reserved_ip
  ON vms(reserved_ip) WHERE reserved_ip IS NOT NULL;
`)
	if err != nil {
		return err
	}
	var value string
	err = s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&value)
	if err == sql.ErrNoRows {
		_, err = s.db.Exec(
			`INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?)`,
			fmt.Sprintf("%d", domain.SchemaVersion),
		)
		return err
	}
	if err != nil {
		return err
	}
	found, err := parseSchemaVersion(value)
	if err != nil {
		return err
	}
	if found == projectTLSProfileSchemaVersion || isHostShutdownSchema(found) || found == projectPortRecoverySchemaVersion {
		return nil // preflight validated the fenced schema and its underlying version
	}
	feature, err := s.hasSecurityGroupHistoryLocked()
	if err != nil {
		return err
	}
	target := domain.SchemaVersion
	if feature || found == domain.SecurityGroupSchemaVersion {
		target = domain.SecurityGroupSchemaVersion
	}
	if found == domain.LiveMigrationSchemaVersion || isProjectSchema(found) {
		target = found
	}
	_, err = s.db.Exec(
		`UPDATE schema_meta SET value=? WHERE key='schema_version'`,
		fmt.Sprintf("%d", target),
	)
	return err
}

func (s *Store) ensureColumn(table, col, decl string) error {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == col {
			return nil
		}
	}
	_, err = s.db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + col + ` ` + decl)
	return err
}

type vmPayload struct {
	RetiredData         []domain.RetiredData        `json:"retired_data,omitempty"`
	RetirementRetention *domain.RetirementRetention `json:"retirement_retention,omitempty"`

	RetainDataRetirement        bool                `json:"retain_data_retirement,omitempty"`
	RetainDataRetirementVersion int                 `json:"retain_data_retirement_version,omitempty"`
	RetainDataInventorySHA256   string              `json:"retain_data_inventory_sha256,omitempty"`
	RetainedDataSHA256          string              `json:"retained_data_sha256,omitempty"`
	NodeID                      string              `json:"node_id,omitempty"`
	ImportedInventory           json.RawMessage     `json:"imported_inventory,omitempty"`
	RetainedImportInventories   []json.RawMessage   `json:"retained_import_inventories,omitempty"`
	LibvirtName                 string              `json:"libvirt_name"`
	LibvirtUUID                 string              `json:"libvirt_uuid"`
	Mac                         string              `json:"mac"`
	DiskGB                      int                 `json:"disk_gb"`
	MemoryMB                    int                 `json:"memory_mb,omitempty"`
	VCPUs                       int                 `json:"vcpus,omitempty"`
	SubnetID                    string              `json:"subnet_id,omitempty"`
	BridgePortHash              string              `json:"bridge_port_hash,omitempty"`
	NetworkName                 string              `json:"network_name,omitempty"`
	Gateway                     string              `json:"gateway,omitempty"`
	DNSServers                  []string            `json:"dns_servers,omitempty"`
	Volumes                     []domain.Volume     `json:"volumes"`
	Generations                 []domain.Generation `json:"generations"`
}

func payloadJSON(vm domain.VmRecord) (string, error) {
	p := vmPayload{
		RetiredData:                 vm.RetiredData,
		RetirementRetention:         vm.RetirementRetention,
		RetainDataRetirement:        vm.RetainDataRetirement,
		RetainDataRetirementVersion: vm.RetainDataRetirementVersion,
		RetainDataInventorySHA256:   vm.RetainDataInventorySHA256,
		RetainedDataSHA256:          vm.RetainedDataSHA256,
		NodeID:                      vm.NodeID, ImportedInventory: vm.ImportedInventory, RetainedImportInventories: vm.RetainedImportInventories,
		LibvirtName:    vm.LibvirtName,
		LibvirtUUID:    vm.LibvirtUUID,
		Mac:            vm.Mac,
		DiskGB:         vm.DiskGB,
		MemoryMB:       vm.MemoryMB,
		VCPUs:          vm.VCPUs,
		SubnetID:       vm.SubnetID,
		NetworkName:    vm.NetworkName,
		BridgePortHash: vm.BridgePortHash,
		Gateway:        vm.Gateway,
		DNSServers:     vm.DNSServers,
		Volumes:        vm.Volumes,
		Generations:    vm.Generations,
	}
	if p.Volumes == nil {
		p.Volumes = []domain.Volume{}
	}
	if p.Generations == nil {
		p.Generations = []domain.Generation{}
	}
	if p.DiskGB == 0 {
		p.DiskGB = 10
	}
	b, err := json.Marshal(p)
	return string(b), err
}

func (s *Store) PutVM(vm domain.VmRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	if err := s.putVMTx(vm); err != nil {
		return err
	}
	_, err := s.db.Exec(`COMMIT`)
	return err
}

func (s *Store) putVMTx(vm domain.VmRecord) error {
	if s.project != nil {
		var retired bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM vms WHERE vm_id=? AND json_extract(payload,'$.retain_data_retirement')=1)`, vm.VmID).Scan(&retired); err != nil {
			return err
		}
		if retired || vm.RetainDataRetirement {
			return sgError(domain.CodeOwnership, "retired VM requires its original lifecycle operation")
		}
	}
	if err := s.requireNoLiveMigrationFenceLocked(vm.VmID); err != nil {
		return err
	}
	if err := s.checkIPReservationLocked(vm); err != nil {
		return err
	}
	payload, err := payloadJSON(vm)
	if err != nil {
		return err
	}
	dp := 0
	if vm.DataProtected {
		dp = 1
	}
	var q any
	if vm.QuarantineStartedAt != nil {
		q = *vm.QuarantineStartedAt
	}
	result, err := s.db.Exec(`
INSERT INTO vms(
  vm_id, name, state, data_protected, ip, active_generation_id, version,
  quarantine_started_at, reserved_name, reserved_ip, payload
) VALUES (?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(vm_id) DO UPDATE SET
  name=excluded.name,
  state=excluded.state,
  data_protected=excluded.data_protected,
  ip=excluded.ip,
  active_generation_id=excluded.active_generation_id,
  version=excluded.version,
  quarantine_started_at=excluded.quarantine_started_at,
  reserved_name=excluded.reserved_name,
  reserved_ip=excluded.reserved_ip,
  payload=excluded.payload
WHERE NOT EXISTS (SELECT 1 FROM operations WHERE operation_id=vms.fencing_op_id AND op_type IN ('security_group','security_group_link','grow-disk'))
`, vm.VmID, vm.Name, string(vm.State), dp, nullStr(vm.IP), nullStr(vm.ActiveGenerationID),
		vm.Version, q, nullStr(vm.ReservedName), nullStr(vm.ReservedIP), payload)
	if err == nil {
		if n, _ := result.RowsAffected(); n != 1 {
			return sgError(domain.CodeConflict, "VM participant is fenced")
		}
	}
	return err
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func scanVM(row rowScanner) (domain.VmRecord, error) {
	var vm domain.VmRecord
	var dp int
	var ip, ag, rn, rip sql.NullString
	var q sql.NullFloat64
	var payload string
	err := row.Scan(
		&vm.VmID, &vm.Name, &vm.State, &dp, &ip, &ag, &vm.Version, &q, &rn, &rip, &payload,
	)
	if err == sql.ErrNoRows {
		return vm, &policy.Error{Code: domain.CodeNotFound, Message: "vm not found"}
	}
	if err != nil {
		return vm, err
	}
	vm.DataProtected = dp != 0
	if ip.Valid {
		vm.IP = ip.String
	}
	if ag.Valid {
		vm.ActiveGenerationID = ag.String
	}
	if q.Valid {
		v := q.Float64
		vm.QuarantineStartedAt = &v
	}
	if rn.Valid {
		vm.ReservedName = rn.String
	}
	if rip.Valid {
		vm.ReservedIP = rip.String
	}
	var p vmPayload
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return vm, err
	}
	vm.RetiredData = p.RetiredData
	vm.RetainDataRetirement = p.RetainDataRetirement
	vm.RetirementRetention = p.RetirementRetention
	vm.RetainDataRetirementVersion = p.RetainDataRetirementVersion
	vm.RetainDataInventorySHA256 = p.RetainDataInventorySHA256
	vm.RetainedDataSHA256 = p.RetainedDataSHA256
	vm.NodeID = p.NodeID
	vm.ImportedInventory = p.ImportedInventory
	vm.RetainedImportInventories = p.RetainedImportInventories
	vm.LibvirtName = p.LibvirtName
	vm.LibvirtUUID = p.LibvirtUUID
	vm.Mac = p.Mac
	vm.DiskGB = p.DiskGB
	vm.MemoryMB = p.MemoryMB
	vm.VCPUs = p.VCPUs
	vm.SubnetID = p.SubnetID
	vm.NetworkName = p.NetworkName
	vm.BridgePortHash = p.BridgePortHash
	vm.Gateway = p.Gateway
	vm.DNSServers = p.DNSServers
	vm.Volumes = p.Volumes
	vm.Generations = p.Generations
	if vm.DiskGB == 0 {
		vm.DiskGB = 10
	}
	return vm, nil
}

func (s *Store) GetVM(vmID string) (domain.VmRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getVMLocked(vmID)
}

func (s *Store) getVMLocked(vmID string) (domain.VmRecord, error) {
	row := s.db.QueryRow(`
SELECT vm_id, name, state, data_protected, ip, active_generation_id, version,
       quarantine_started_at, reserved_name, reserved_ip, payload
FROM vms WHERE vm_id=?`, vmID)
	vm, err := scanVM(row)
	if err != nil {
		if pe, ok := err.(*policy.Error); ok && pe.Code == domain.CodeNotFound {
			pe.Message = fmt.Sprintf("vm %s", vmID)
		}
		return vm, err
	}
	return vm, nil
}

// ListVMs returns all VM rows (G5 API list).
func (s *Store) ListVMs() ([]domain.VmRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`
SELECT vm_id, name, state, data_protected, ip, active_generation_id, version,
       quarantine_started_at, reserved_name, reserved_ip, payload
FROM vms ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.VmRecord
	for rows.Next() {
		vm, err := scanVM(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, vm)
	}
	return out, rows.Err()
}

func (s *Store) BumpVM(vm domain.VmRecord, expectedVersion int) (domain.VmRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	payload, err := payloadJSON(vm)
	if err != nil {
		return vm, err
	}
	// Match Python store: BEGIN IMMEDIATE for cross-process OCC.
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return vm, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.requireNoLiveMigrationFenceLocked(vm.VmID); err != nil {
		return vm, err
	}
	if err := s.checkIPReservationLocked(vm); err != nil {
		return vm, err
	}
	var actual int
	err = s.db.QueryRow(`SELECT version FROM vms WHERE vm_id=?`, vm.VmID).Scan(&actual)
	if err == sql.ErrNoRows {
		return vm, &policy.Error{Code: domain.CodeNotFound, Message: fmt.Sprintf("vm %s", vm.VmID)}
	}
	if err != nil {
		return vm, err
	}
	if actual != expectedVersion {
		return vm, &policy.Error{
			Code:    domain.CodeOCC,
			Message: "vm version mismatch",
			Details: map[string]any{"expected": expectedVersion, "actual": actual},
		}
	}
	var sgFence int
	if err := s.db.QueryRow(`SELECT count(*) FROM vms v JOIN operations o ON o.operation_id=v.fencing_op_id WHERE v.vm_id=? AND o.op_type IN ('security_group','security_group_link','grow-disk')`, vm.VmID).Scan(&sgFence); err != nil {
		return vm, err
	}
	if sgFence != 0 {
		return vm, sgError(domain.CodeConflict, "VM participant is fenced")
	}
	dp := 0
	if vm.DataProtected {
		dp = 1
	}
	var q any
	if vm.QuarantineStartedAt != nil {
		q = *vm.QuarantineStartedAt
	}
	newVersion := expectedVersion + 1
	_, err = s.db.Exec(`
UPDATE vms SET
  name=?, state=?, data_protected=?, ip=?, active_generation_id=?,
  version=?, quarantine_started_at=?, reserved_name=?, reserved_ip=?,
  payload=?
WHERE vm_id=?`,
		vm.Name, string(vm.State), dp, nullStr(vm.IP), nullStr(vm.ActiveGenerationID),
		newVersion, q, nullStr(vm.ReservedName), nullStr(vm.ReservedIP), payload, vm.VmID,
	)
	if err != nil {
		return vm, err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		_, _ = s.db.Exec(`ROLLBACK`)
		committed = true // defer skip second rollback
		return vm, err
	}
	if _, err := s.db.Exec(`COMMIT`); err != nil {
		return vm, err
	}
	committed = true
	vm.Version = newVersion
	return vm, nil
}

func (s *Store) FindReservationConflict(name, ip, exceptVmID string) (*domain.VmRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findReservationConflictTx(name, ip, exceptVmID)
}

func (s *Store) findReservationConflictTx(name, ip, exceptVmID string) (*domain.VmRecord, error) {
	rows, err := s.db.Query(`SELECT vm_id, name, state, data_protected, ip, active_generation_id, version,
       quarantine_started_at, reserved_name, reserved_ip, payload
FROM vms WHERE state IN ('active','stopped','quarantined') OR EXISTS (SELECT 1 FROM operations WHERE operations.vm_id=vms.vm_id AND op_type='ip_reservation')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var vm domain.VmRecord
		var dp int
		var ipN, ag, rn, rip sql.NullString
		var q sql.NullFloat64
		var payload string
		if err := rows.Scan(&vm.VmID, &vm.Name, &vm.State, &dp, &ipN, &ag, &vm.Version, &q, &rn, &rip, &payload); err != nil {
			return nil, err
		}
		vm.DataProtected = dp != 0
		if ipN.Valid {
			vm.IP = ipN.String
		}
		if rn.Valid {
			vm.ReservedName = rn.String
		}
		if rip.Valid {
			vm.ReservedIP = rip.String
		}
		if exceptVmID != "" && vm.VmID == exceptVmID {
			continue
		}
		if name != "" && (vm.Name == name || vm.ReservedName == name) {
			return &vm, nil
		}
		if ip != "" && (vm.IP == ip || vm.ReservedIP == ip) {
			return &vm, nil
		}
	}
	return nil, rows.Err()
}

// MatchExistingClientToken validates a prior client_token row against the
// caller's intended op (type/vm/payload). Used by CreateOperation replay and
// by enroll when the VM is already present (must not skip token checks).
func MatchExistingClientToken(existing domain.Operation, opType domain.OpType, vmID, payload string) error {
	return matchExistingOp(existing, opType, vmID, payload)
}

func matchExistingOp(existing domain.Operation, opType domain.OpType, vmID, payload string) error {
	if existing.OpType != opType {
		return &policy.Error{
			Code:    domain.CodeConflict,
			Message: "client_token reused for different operation",
			Details: map[string]any{"field": "op_type"},
		}
	}
	if opType != domain.OpCreate && existing.VmID != vmID {
		return &policy.Error{
			Code:    domain.CodeConflict,
			Message: "client_token reused for different operation",
			Details: map[string]any{"field": "vm_id"},
		}
	}
	want := payload
	if want == "" {
		want = "{}"
	}
	got := existing.Payload
	if got == "" {
		got = "{}"
	}
	if got != want {
		return &policy.Error{
			Code:    domain.CodeConflict,
			Message: "client_token payload mismatch",
			Details: map[string]any{"field": "payload"},
		}
	}
	return nil
}

func dedicatedOperation(kind domain.OpType) bool {
	switch kind {
	case domain.OpLiveMigrate, domain.OpGrowDisk, OpSecurityGroup, OpIPReservation, OpSecurityGroupLink, OpProjectNetwork, OpProjectManagedPostgreSQL, OpProjectPortRecovery:
		return true
	default:
		return false
	}
}

// CreateOperation inserts a journal row. reused=true means an existing client_token row
// was returned (idempotent replay or UNIQUE race re-read) — caller must not treat it as new work.
func (s *Store) CreateOperation(opType domain.OpType, vmID, stage, clientToken, payload string, expected *int) (domain.Operation, bool, error) {
	if dedicatedOperation(opType) {
		return domain.Operation{}, false, sgError(domain.CodePolicyDeny, "feature operation requires dedicated atomic admission")
	}
	if (opType == domain.OpRetire || opType == domain.OpProtectData || opType == domain.OpHoldRetiredData || opType == domain.OpReleaseRetiredData) && s.project == nil {
		return domain.Operation{}, false, sgError(domain.CodePolicyDeny, "retirement requires a project journal")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project != nil {
		if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
			return domain.Operation{}, false, err
		}
		defer s.db.Exec(`ROLLBACK`)
	}
	if payload == "" {
		payload = "{}"
	}
	if clientToken != "" {
		if existing, err := s.getOperationByClientTokenLocked(clientToken); err == nil {
			if err := matchExistingOp(existing, opType, vmID, payload); err != nil {
				return existing, true, err
			}
			return existing, true, nil
		} else if s.project != nil {
			var pe *policy.Error
			if !errors.As(err, &pe) || pe.Code != domain.CodeNotFound {
				return domain.Operation{}, false, err
			}
		}
	}
	if opType == domain.OpHoldRetiredData || opType == domain.OpReleaseRetiredData {
		if _, err := projectTokenActor(clientToken, s.project.Authority()); err != nil {
			return domain.Operation{}, false, err
		}
		vm, err := s.getVMLocked(vmID)
		if err != nil {
			return domain.Operation{}, false, err
		}
		if expected == nil || vm.Version != *expected {
			return domain.Operation{}, false, sgError(domain.CodeOCC, "retired DATA VM version changed")
		}
		var fence sql.NullString
		if err = s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=?`, vmID).Scan(&fence); err != nil {
			return domain.Operation{}, false, err
		}
		if fence.Valid {
			return domain.Operation{}, false, sgError(domain.CodeConflict, "retired DATA VM is fenced")
		}
	}
	if opType == domain.OpRetire {
		if err := s.fenceProjectRetirementSchemaLocked(); err != nil {
			return domain.Operation{}, false, err
		}
	}
	var lease *ProjectSubnetLease
	if s.project != nil && opType == domain.OpCreate {
		if clientToken == "" {
			return domain.Operation{}, false, sgError(domain.CodeUsage, "project create requires original client token")
		}
		var err error
		lease, err = s.admitProjectCreateLocked(payload, clientToken)
		if err != nil {
			return domain.Operation{}, false, err
		}
	}
	if s.project != nil && opType == domain.OpVolume {
		var request struct {
			Action string `json:"action"`
			SizeGB int    `json:"size_gb"`
		}
		if err := json.Unmarshal([]byte(payload), &request); err != nil {
			return domain.Operation{}, false, sgError(domain.CodeUsage, "invalid project DATA intent")
		}
		if request.Action == domain.SecondaryDataCreate {
			pin := s.project.SecondaryData
			if pin == nil || pin.VMID != vmID || request.SizeGB != pin.SizeGB {
				return domain.Operation{}, false, sgError(domain.CodeOwnership, "secondary DATA intent differs from project policy")
			}
			var admitted int
			if err := s.db.QueryRow(`SELECT count(*) FROM operations
WHERE op_type='volume' AND vm_id=? AND json_extract(payload,'$.action')=?
AND status IN ('pending','running','blocked','succeeded')`, vmID, domain.SecondaryDataCreate).Scan(&admitted); err != nil {
				return domain.Operation{}, false, err
			}
			if admitted != 0 {
				return domain.Operation{}, false, sgError(domain.CodeConflict, "secondary DATA already admitted")
			}
			usage, err := s.projectUsageLocked()
			if err != nil {
				return domain.Operation{}, false, err
			}
			if int64(pin.SizeGB) > usage.DiskLimit-usage.Disk {
				return domain.Operation{}, false, sgError(domain.CodeStorageFull, "project DATA quota exhausted")
			}
		}
	}
	if s.project != nil {
		if _, err := projectTokenActor(clientToken, s.project.Authority()); err != nil {
			return domain.Operation{}, false, err
		}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	op := domain.Operation{
		OperationID:       fmt.Sprintf("op-%d", time.Now().UnixNano()),
		OpType:            opType,
		VmID:              vmID,
		Status:            domain.OpPending,
		Stage:             stage,
		CreatedAt:         now,
		UpdatedAt:         now,
		ExpectedVmVersion: expected,
		ClientToken:       clientToken,
		Payload:           payload,
	}
	var exp any
	if expected != nil {
		exp = *expected
	}
	var tok any
	if clientToken != "" {
		tok = clientToken
	}
	_, err := s.db.Exec(`
INSERT INTO operations(
  operation_id, op_type, vm_id, status, stage, created_at, updated_at,
  expected_vm_version, payload, client_token
) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		op.OperationID, string(op.OpType), nullStr(vmID), string(op.Status), op.Stage,
		op.CreatedAt, op.UpdatedAt, exp, payload, tok,
	)
	if err != nil && clientToken != "" && isUniqueConflict(err) {
		// Concurrent insert won the UNIQUE race — re-read and validate.
		existing, rerr := s.getOperationByClientTokenLocked(clientToken)
		if rerr != nil {
			return op, false, err
		}
		if merr := matchExistingOp(existing, opType, vmID, payload); merr != nil {
			return existing, true, merr
		}
		return existing, true, nil
	}
	if err == nil && s.project != nil {
		actor, _ := projectTokenActor(clientToken, s.project.Authority())
		evidence, _ := json.Marshal(map[string]string{"project_id": s.project.ID, "authority_sha256": s.project.Authority(), "actor": actor})
		_, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,'project_admission',?,?)`, op.OperationID, string(evidence), now)
	}
	if err == nil && lease != nil {
		err = s.appendLiveAuditLocked(op.OperationID, projectSubnetLeaseEvent, lease)
	}
	if err == nil && s.project != nil {
		if s.FailNextCommit != nil {
			err = s.FailNextCommit
			s.FailNextCommit = nil
		} else {
			_, err = s.db.Exec(`COMMIT`)
		}
	}
	return op, false, err
}

func isUniqueConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "constraint")
}

// ClaimVMOp atomically admits OCC and fences the VM to opID until Complete/proven release.
// Holds exclusion across the full host sequence (not a lock-free SELECT).
// Refuses when another fence is held or any BLOCKED op exists for the VM (recovery required).
func (s *Store) ClaimVMOp(vmID, opID string, expectedVersion int) error {
	return s.claimVMOp(vmID, opID, expectedVersion, nil)
}

func (s *Store) claimVMOp(vmID, opID string, expectedVersion int, binding *PowerNodeBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if opID == "" {
		return &policy.Error{Code: domain.CodeInternal, Message: "claim requires operation_id"}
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
	if err := s.claimVMOpLocked(vmID, opID, expectedVersion, binding); err != nil {
		return err
	}
	if _, err := s.db.Exec(`COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

// claimVMOpLocked runs inside the caller's write transaction. Native effects
// hold this fence across dispatch; metadata-only transitions consume it in the
// same transaction that validates capacity and records the final VM version.
func (s *Store) claimVMOpLocked(vmID, opID string, expectedVersion int, binding *PowerNodeBinding) error {
	if reservation, err := s.ipReservationLocked(vmID); err != nil {
		return err
	} else if reservation != nil {
		intent, err := s.getOperationLocked(opID)
		if err != nil {
			return err
		}
		if intent.OpType != domain.OpStart && intent.OpType != domain.OpStop {
			return sgError(domain.CodePolicyDeny, "static IP reservation lifecycle supports only power until closed-port integration")
		}
	}
	var actual int
	var fence sql.NullString
	err := s.db.QueryRow(
		`SELECT version, fencing_op_id FROM vms WHERE vm_id=?`, vmID,
	).Scan(&actual, &fence)
	if err == sql.ErrNoRows {
		return &policy.Error{Code: domain.CodeNotFound, Message: fmt.Sprintf("vm %s", vmID)}
	}
	if err != nil {
		return err
	}
	if actual != expectedVersion {
		return &policy.Error{
			Code:    domain.CodeOCC,
			Message: "vm version mismatch",
			Details: map[string]any{"expected": expectedVersion, "actual": actual},
		}
	}
	var blockedID string
	berr := s.db.QueryRow(
		`SELECT operation_id FROM operations WHERE vm_id=? AND status=? LIMIT 1`,
		vmID, string(domain.OpBlocked),
	).Scan(&blockedID)
	if berr == nil {
		return &policy.Error{
			Code:    domain.CodeConflict,
			Message: "vm has blocked operation; recovery required before mutate",
			Details: map[string]any{"blocked_operation_id": blockedID},
		}
	}
	if berr != nil && berr != sql.ErrNoRows {
		return berr
	}
	if fence.Valid && fence.String != "" && fence.String != opID {
		return &policy.Error{
			Code:    domain.CodeConflict,
			Message: "vm operation in progress",
			Details: map[string]any{"fencing_op_id": fence.String, "op_id": opID},
		}
	}
	if s.project != nil && !fence.Valid {
		if err := s.checkRetirementClaimLocked(vmID, opID); err != nil {
			return err
		}
	}
	if binding != nil {
		if err := s.bindPowerLocked(vmID, opID, expectedVersion, *binding); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec(
		`UPDATE vms SET fencing_op_id=? WHERE vm_id=?`, opID, vmID,
	); err != nil {
		return err
	}
	return nil
}

// ReleaseVMClaim clears fencing_op_id when it matches opID.
// Only for proven no-effect paths (claim held, host never invoked). Never for unknown host outcomes.
func (s *Store) ReleaseVMClaim(vmID, opID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releaseVMClaimLocked(vmID, opID)
}

func (s *Store) releaseVMClaimLocked(vmID, opID string) error {
	if opID == "" {
		return nil
	}
	if op, err := s.getOperationLocked(opID); err == nil && dedicatedOperation(op.OpType) {
		return sgError(domain.CodePolicyDeny, "feature fences require dedicated original-intent resolution")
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
	if _, err := s.db.Exec(
		`UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=?`,
		vmID, opID,
	); err != nil {
		return err
	}
	if _, err := s.db.Exec(`COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

const ResolveBlockedReplaceStage = "ambiguous_host_outcome"
const ResolveBlockedObservedStage = "observed_no_cutover"
const ResolveBlockedAuditEvent = "observed_no_cutover"

type ResolveBlockedSpec struct {
	VmID            string
	OperationID     string
	ExpectedVersion int
	Observation     string // server-assembled JSON; never client proof
}

type AuditEvent struct {
	OperationID string
	Event       string
	Payload     string
	CreatedAt   float64
}

// ResolveBlockedNoCutover CAS-updates a blocked replace_generation to resolved,
// clears the matching fence+version, and appends audit in one transaction.
// Original error_code/error_message/payload stay. Rollback on any mismatch.
func (s *Store) ResolveBlockedNoCutover(spec ResolveBlockedSpec) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if spec.OperationID == "" || spec.VmID == "" {
		return domain.Operation{}, &policy.Error{
			Code: domain.CodeUsage, Message: "resolve-blocked requires vm_id and operation_id",
		}
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(spec.OperationID)
	if err != nil {
		return op, err
	}
	if op.Status == domain.OpResolved && op.OpType == domain.OpReplaceGeneration && op.VmID == spec.VmID {
		if _, err := s.db.Exec(`COMMIT`); err != nil {
			return op, err
		}
		committed = true
		return op, nil
	}
	if op.Status != domain.OpBlocked {
		return op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "operation is not blocked",
			Details: map[string]any{"status": string(op.Status), "operation_id": spec.OperationID},
		}
	}
	if op.OpType != domain.OpReplaceGeneration {
		return op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "resolve-blocked admits only blocked replace_generation",
			Details: map[string]any{"op_type": string(op.OpType)},
		}
	}
	if op.Stage != ResolveBlockedReplaceStage {
		return op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "resolve-blocked admits only ambiguous_host_outcome replace",
			Details: map[string]any{"stage": op.Stage},
		}
	}
	if op.VmID != spec.VmID {
		return op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "blocked operation vm_id mismatch",
			Details: map[string]any{"op_vm_id": op.VmID, "vm_id": spec.VmID},
		}
	}
	obs := spec.Observation
	if strings.TrimSpace(obs) == "" {
		obs = "{}"
	}
	now := float64(time.Now().UnixNano()) / 1e9
	res, err := s.db.Exec(`
UPDATE operations SET status=?, stage=?, updated_at=?
WHERE operation_id=? AND status=? AND op_type=? AND stage=? AND vm_id=?`,
		string(domain.OpResolved), ResolveBlockedObservedStage, now,
		spec.OperationID, string(domain.OpBlocked), string(domain.OpReplaceGeneration),
		ResolveBlockedReplaceStage, spec.VmID,
	)
	if err != nil {
		return op, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return op, &policy.Error{
			Code:    domain.CodeOCC,
			Message: "blocked operation CAS lost race",
			Details: map[string]any{"operation_id": spec.OperationID},
		}
	}
	res, err = s.db.Exec(`
UPDATE vms SET fencing_op_id=NULL WHERE vm_id=? AND fencing_op_id=? AND version=?`,
		spec.VmID, spec.OperationID, spec.ExpectedVersion,
	)
	if err != nil {
		return op, err
	}
	n, _ = res.RowsAffected()
	if n != 1 {
		return op, &policy.Error{
			Code:    domain.CodeOCC,
			Message: "vm fence/version CAS lost race",
			Details: map[string]any{
				"vm_id": spec.VmID, "operation_id": spec.OperationID, "expected": spec.ExpectedVersion,
			},
		}
	}
	if _, err := s.db.Exec(
		`INSERT INTO operation_audit(operation_id, event, payload, created_at) VALUES (?,?,?,?)`,
		spec.OperationID, ResolveBlockedAuditEvent, obs, now,
	); err != nil {
		return op, err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		_, _ = s.db.Exec(`ROLLBACK`)
		committed = true
		return op, err
	}
	if _, err := s.db.Exec(`COMMIT`); err != nil {
		return op, err
	}
	committed = true
	op.Status = domain.OpResolved
	op.Stage = ResolveBlockedObservedStage
	op.UpdatedAt = now
	return op, nil
}

func (s *Store) ListOperationAudit(opID string) ([]AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT operation_id, event, payload, created_at FROM operation_audit WHERE operation_id=? ORDER BY id ASC`,
		opID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var a AuditEvent
		if err := rows.Scan(&a.OperationID, &a.Event, &a.Payload, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// FencingOpID returns the durable claim owner (empty if none).
func (s *Store) FencingOpID(vmID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fence sql.NullString
	err := s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=?`, vmID).Scan(&fence)
	if err == sql.ErrNoRows {
		return "", &policy.Error{Code: domain.CodeNotFound, Message: fmt.Sprintf("vm %s", vmID)}
	}
	if err != nil {
		return "", err
	}
	if fence.Valid {
		return fence.String, nil
	}
	return "", nil
}

// BlockClaimedKeepFence marks the operation BLOCKED and never clears fencing_op_id.
// Unknown/ambiguous host outcomes must use this — fence retention is intentional.
func (s *Store) BlockClaimedKeepFence(opID, vmID, stage, errCode, errMsg string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return domain.Operation{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return op, err
	}
	// Intentionally do not UPDATE vms.fencing_op_id — retain any matching claim.
	if op.OpType == domain.OpGrowDisk {
		var owns bool
		if err = s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM vms WHERE vm_id=? AND fencing_op_id=?)`, vmID, opID).Scan(&owns); err != nil {
			return op, err
		}
		if !owns || vmID != op.VmID || (op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
			return op, sgError(domain.CodeConflict, "disk grow fence unavailable")
		}
		// Blocking preserves proof of whether libvirt could have received a request.
		stage = op.Stage
	} else if dedicatedOperation(op.OpType) {
		return op, sgError(domain.CodePolicyDeny, "feature operation requires dedicated blocking")
	}
	if stage == "" {
		stage = "reconcile_unknown"
	}
	op.Status = domain.OpBlocked
	op.Stage = stage
	op.ErrorCode = errCode
	op.ErrorMessage = errMsg
	op.UpdatedAt = float64(time.Now().UnixNano()) / 1e9
	if vmID != "" {
		op.VmID = vmID
	}
	_, err = s.db.Exec(`
UPDATE operations SET status=?, stage=?, error_code=?, error_message=?, updated_at=?, vm_id=?
WHERE operation_id=?`,
		string(op.Status), op.Stage, nullStr(op.ErrorCode), nullStr(op.ErrorMessage),
		op.UpdatedAt, nullStr(op.VmID), opID,
	)
	if err != nil {
		return op, err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		_, _ = s.db.Exec(`ROLLBACK`)
		committed = true
		return op, err
	}
	if _, err := s.db.Exec(`COMMIT`); err != nil {
		return op, err
	}
	committed = true
	return op, nil
}

// CompleteClaimedOp atomically applies VM state/version, clears the claim, and marks the op succeeded.
func (s *Store) CompleteClaimedOp(vm domain.VmRecord, expectedVersion int, opID string) (domain.VmRecord, domain.Operation, error) {
	return s.completeClaimedOp(vm, expectedVersion, opID, "", false, false)
}

// CompleteObservedVolume is reachable only after explicit filesystem/XML
// observation; it never reissues a host operation. DATA is retained on abort.
func (s *Store) CompleteObservedVolume(vm domain.VmRecord, expectedVersion int, opID string, aborted bool) (domain.VmRecord, domain.Operation, error) {
	return s.completeClaimedOp(vm, expectedVersion, opID, domain.OpVolume, aborted, false)
}

// CompleteObservedBridgePort is called after observing the fenced domain.
func (s *Store) CompleteObservedBridgePort(vm domain.VmRecord, expectedVersion int, opID string, aborted bool) (domain.VmRecord, domain.Operation, error) {
	return s.completeClaimedOp(vm, expectedVersion, opID, domain.OpBridgePort, aborted, false)
}

func (s *Store) CompleteObservedBackupPort(vm domain.VmRecord, expectedVersion int, opID string, aborted bool) (domain.VmRecord, domain.Operation, error) {
	return s.completeClaimedOp(vm, expectedVersion, opID, domain.OpBackupPort, aborted, false)
}

// CompleteGuestDNSRollback records a verified restoration and releases its original fence.
func (s *Store) CompleteGuestDNSRollback(vm domain.VmRecord, expectedVersion int, opID string) (domain.VmRecord, domain.Operation, error) {
	return s.completeClaimedOp(vm, expectedVersion, opID, OpGuestDNS, true, false)
}

// CompleteObservedRetiredGC records verified native cleanup on the original
// fenced operation, after the caller has observed domain absence and intact DATA.
func (s *Store) CompleteObservedRetiredGC(vm domain.VmRecord, expectedVersion int, opID string) (domain.VmRecord, domain.Operation, error) {
	return s.completeClaimedOp(vm, expectedVersion, opID, domain.OpGC, false, false)
}

// CompleteProjectRetirement atomically claims and completes a metadata-only
// retirement, restore or DATA protection. A crash before commit leaves VM and quota at
// the prior version and installs no fence.
func (s *Store) CompleteProjectRetirement(vm domain.VmRecord, expectedVersion int, opID string) (domain.VmRecord, domain.Operation, error) {
	return s.completeClaimedOp(vm, expectedVersion, opID, "", false, true)
}

func (s *Store) completeClaimedOp(vm domain.VmRecord, expectedVersion int, opID string, recovery domain.OpType, aborted, claimMetadata bool) (domain.VmRecord, domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	payload, err := payloadJSON(vm)
	if err != nil {
		return vm, domain.Operation{}, err
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return vm, domain.Operation{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkIPReservationLocked(vm); err != nil {
		return vm, domain.Operation{}, err
	}
	op, err := s.getOperationLocked(opID)
	if err != nil {
		return vm, op, err
	}
	if dedicatedOperation(op.OpType) {
		return vm, op, sgError(domain.CodePolicyDeny, "feature operation requires dedicated atomic completion")
	}
	if claimMetadata {
		if s.project == nil || (op.OpType != domain.OpRetire && op.OpType != domain.OpRestore && op.OpType != domain.OpProtectData && op.OpType != domain.OpHoldRetiredData && op.OpType != domain.OpReleaseRetiredData) {
			return vm, op, sgError(domain.CodePolicyDeny, "atomic metadata completion requires project authority")
		}
		if op.OpType == domain.OpRestore {
			prior, err := s.getVMLocked(vm.VmID)
			if err != nil {
				return vm, op, err
			}
			if !prior.RetainDataRetirement {
				return vm, op, sgError(domain.CodePolicyDeny, "atomic restore requires a retained DATA retirement")
			}
		}
		if err := s.claimVMOpLocked(vm.VmID, opID, expectedVersion, nil); err != nil {
			return vm, op, err
		}
	}
	if s.project != nil {
		if op.OpType == domain.OpProtectData {
			if !claimMetadata {
				return vm, op, sgError(domain.CodePolicyDeny, "DATA protection requires atomic claim")
			}
			if err := s.checkLegacyDataProtectionLocked(vm, expectedVersion, op); err != nil {
				return vm, op, err
			}
		}
		if err := s.checkRetirementCompletionLocked(vm, op); err != nil {
			return vm, op, err
		}
	}
	if op.OpType == domain.OpBridgePort || recovery == domain.OpBridgePort {
		if s.project == nil || op.OpType != domain.OpBridgePort || recovery != domain.OpBridgePort ||
			op.VmID != vm.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != expectedVersion ||
			(op.Status != domain.OpRunning && op.Status != domain.OpBlocked) {
			return vm, op, sgError(domain.CodePolicyDeny, "bridge port requires its original fenced operation")
		}
		var intent domain.BridgePortIntent
		prior, readErr := s.getVMLocked(vm.VmID)
		if readErr != nil {
			return vm, op, readErr
		}
		if json.Unmarshal([]byte(op.Payload), &intent) != nil || !intent.Matches(prior) {
			return vm, op, sgError(domain.CodeOwnership, "bridge port VM binding changed")
		}
		if !aborted {
			prior.BridgePortHash = intent.After
		}
		want, _ := json.Marshal(prior)
		got, _ := json.Marshal(vm)
		if string(want) != string(got) {
			return vm, op, sgError(domain.CodeOwnership, "bridge port completion changes unrelated VM state")
		}
	}

	if op.OpType == domain.OpBackupPort || recovery == domain.OpBackupPort {
		prior, readErr := s.getVMLocked(vm.VmID)
		if readErr != nil {
			return vm, op, readErr
		}
		var intent domain.BackupPortIntent
		if s.project == nil || recovery != domain.OpBackupPort || op.OpType != domain.OpBackupPort ||
			op.VmID != vm.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != expectedVersion ||
			(op.Status != domain.OpRunning && op.Status != domain.OpBlocked) ||
			json.Unmarshal([]byte(op.Payload), &intent) != nil || !intent.Matches(prior) || !reflect.DeepEqual(prior, vm) {
			return vm, op, sgError(domain.CodePolicyDeny, "backup file port requires its original fence and unchanged VM")
		}
	}

	if recovery == OpGuestDNS {
		prior, readErr := s.getVMLocked(vm.VmID)
		if readErr != nil {
			return vm, op, readErr
		}
		if op.OpType != OpGuestDNS || (op.Stage != "guest_dns_rollback" && op.Stage != "guest_dns_abort_before") || op.VmID != vm.VmID || op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != expectedVersion || op.Status != domain.OpRunning || !reflect.DeepEqual(prior, vm) {
			return vm, op, sgError(domain.CodePolicyDeny, "guest DNS rollback requires its original running fence and unchanged VM")
		}
	}
	if op.OpType == OpEraseSSDData || recovery == OpEraseSSDData {
		if recovery != OpEraseSSDData {
			return vm, op, sgError(domain.CodePolicyDeny, "SSD DATA requires observed erase completion")
		}
		if err := s.checkSSDDataEraseCompletionLocked(vm, op, expectedVersion); err != nil {
			return vm, op, err
		}
	}
	if op.OpType == domain.OpCollectRetiredData && recovery != domain.OpCollectRetiredData {
		return vm, op, sgError(domain.CodePolicyDeny, "retired DATA requires observed collection")
	}
	if recovery == domain.OpGC && (s.project == nil || !vm.RetainDataRetirement || op.OpType != domain.OpGC || (op.Status != domain.OpBlocked && op.Status != domain.OpRunning)) {
		return vm, op, sgError(domain.CodePolicyDeny, "observed GC requires the original running or blocked project retirement cleanup")
	}
	if recovery == domain.OpVolume {
		runningSecondary := s.project != nil && s.project.SecondaryData != nil &&
			s.project.SecondaryData.VMID == vm.VmID && op.Status == domain.OpBlocked &&
			!aborted && vm.State == domain.VmActive
		if op.OpType != domain.OpVolume || op.VmID != vm.VmID || !vm.DataProtected ||
			(vm.State != domain.VmStopped && !runningSecondary) {
			return vm, op, &policy.Error{Code: domain.CodeOwnership, Message: "observed volume completion binding differs"}
		}
		if runningSecondary {
			var request struct {
				Action   string `json:"action"`
				VolumeID string `json:"volume_id"`
			}
			if json.Unmarshal([]byte(op.Payload), &request) != nil ||
				request.Action != domain.SecondaryDataCreate || request.VolumeID != "data-1" {
				return vm, op, sgError(domain.CodeOwnership, "running DATA operation differs")
			}
		}
		var raw string
		if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='volume_plan'`, opID).Scan(&raw); err != nil {
			return vm, op, err
		}
		var plan struct {
			VM domain.VmRecord `json:"vm"`
		}
		if json.Unmarshal([]byte(raw), &plan) != nil || plan.VM.VmID != vm.VmID || plan.VM.Version != expectedVersion || plan.VM.LibvirtUUID != vm.LibvirtUUID {
			return vm, op, &policy.Error{Code: domain.CodeOwnership, Message: "volume plan owner/version differs"}
		}
		unchanged := vm
		unchanged.Volumes = plan.VM.Volumes
		unchanged.DataProtected = plan.VM.DataProtected
		if runningSecondary {
			unchanged.State = plan.VM.State
			if len(vm.Volumes) != len(plan.VM.Volumes)+1 {
				return vm, op, sgError(domain.CodeOwnership, "secondary DATA inventory differs")
			}
			last := vm.Volumes[len(vm.Volumes)-1]
			if last.VolumeID != domain.SecondaryDataID || last.OwnerVmID != vm.VmID ||
				last.Kind != "data" || !last.DataProtected || last.Profile != domain.SecondaryDataProfile ||
				last.Path != filepath.Join(s.project.StorageRoot, vm.Name, "data", "ssd", "home.qcow2") {
				return vm, op, sgError(domain.CodeOwnership, "secondary DATA volume differs")
			}
		}
		oldBody, _ := json.Marshal(plan.VM)
		newBody, _ := json.Marshal(unchanged)
		if string(oldBody) != string(newBody) {
			return vm, op, &policy.Error{Code: domain.CodeOwnership, Message: "volume completion changes unrelated VM state"}
		}
		for _, old := range plan.VM.Volumes {
			kept := false
			for _, v := range vm.Volumes {
				if v.VolumeID == old.VolumeID && v.Path == old.Path && v.Kind == old.Kind && v.OwnerVmID == old.OwnerVmID && v.SHA256 == old.SHA256 && (!old.DataProtected || v.DataProtected) {
					kept = true
				}
			}
			if !kept {
				return vm, op, &policy.Error{Code: domain.CodeDataProtected, Message: "volume completion would drop DATA"}
			}
		}
		before, _ := json.Marshal(map[string]any{"operation_before": op, "vm_after": vm, "aborted": aborted})
		if _, err := s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, opID, "volume_observed", string(before), float64(time.Now().UnixNano())/1e9); err != nil {
			return vm, op, err
		}
	}
	if op.Status == domain.OpBlocked && recovery == "" {
		return vm, op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "blocked operation cannot complete; claim retained until recovery",
			Details: map[string]any{"status": string(op.Status)},
		}
	}
	if op.Status == domain.OpResolved {
		return vm, op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "resolved operation cannot complete",
			Details: map[string]any{"status": string(op.Status)},
		}
	}
	if op.Status != domain.OpRunning && op.Status != domain.OpPending && !(recovery != "" && op.Status == domain.OpBlocked) {
		return vm, op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "operation not active; cannot complete claim",
			Details: map[string]any{"status": string(op.Status)},
		}
	}
	var actual int
	var fence sql.NullString
	err = s.db.QueryRow(
		`SELECT version, fencing_op_id FROM vms WHERE vm_id=?`, vm.VmID,
	).Scan(&actual, &fence)
	if err == sql.ErrNoRows {
		return vm, op, &policy.Error{Code: domain.CodeNotFound, Message: fmt.Sprintf("vm %s", vm.VmID)}
	}
	if err != nil {
		return vm, op, err
	}
	if actual != expectedVersion {
		return vm, op, &policy.Error{
			Code:    domain.CodeOCC,
			Message: "vm version mismatch",
			Details: map[string]any{"expected": expectedVersion, "actual": actual},
		}
	}
	if !fence.Valid || fence.String != opID {
		return vm, op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "vm claim lost or missing",
			Details: map[string]any{"op_id": opID, "fencing_op_id": fence.String},
		}
	}
	dp := 0
	if vm.DataProtected {
		dp = 1
	}
	var q any
	if vm.QuarantineStartedAt != nil {
		q = *vm.QuarantineStartedAt
	}
	newVersion := expectedVersion + 1
	_, err = s.db.Exec(`
UPDATE vms SET
  name=?, state=?, data_protected=?, ip=?, active_generation_id=?,
  version=?, quarantine_started_at=?, reserved_name=?, reserved_ip=?,
  payload=?, fencing_op_id=NULL
WHERE vm_id=?`,
		vm.Name, string(vm.State), dp, nullStr(vm.IP), nullStr(vm.ActiveGenerationID),
		newVersion, q, nullStr(vm.ReservedName), nullStr(vm.ReservedIP), payload, vm.VmID,
	)
	if err != nil {
		return vm, op, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	priorStage := op.Stage
	op.Status = domain.OpSucceeded
	op.Stage = "done"
	if aborted {
		op.Status = domain.OpResolved
		op.Stage = "retained_no_cutover"
		if recovery == OpGuestDNS {
			if priorStage == "guest_dns_abort_before" {
				op.Stage = "guest_dns_aborted_before"
			} else {
				op.Stage = "guest_dns_rolled_back"
			}
		}
	}
	op.ErrorCode = ""
	op.ErrorMessage = ""
	op.UpdatedAt = now
	op.VmID = vm.VmID
	_, err = s.db.Exec(`
UPDATE operations SET status=?, stage=?, error_code=NULL, error_message=NULL, updated_at=?, vm_id=?
WHERE operation_id=?`,
		string(op.Status), op.Stage, now, nullStr(op.VmID), opID,
	)
	if err != nil {
		return vm, op, err
	}
	if s.FailNextCommit != nil {
		err := s.FailNextCommit
		s.FailNextCommit = nil
		_, _ = s.db.Exec(`ROLLBACK`)
		committed = true
		return vm, op, err
	}
	if _, err := s.db.Exec(`COMMIT`); err != nil {
		return vm, op, err
	}
	committed = true
	vm.Version = newVersion
	return vm, op, nil
}

// BumpVMClaimed is retained for low-level tests; executor completion must use CompleteClaimedOp.
func (s *Store) BumpVMClaimed(vm domain.VmRecord, expectedVersion int, opID string) (domain.VmRecord, error) {
	vmOut, _, err := s.CompleteClaimedOp(vm, expectedVersion, opID)
	return vmOut, err
}

// ReserveAndPutVM inserts a VM under BEGIN IMMEDIATE with name/IP reservation checks
// and unique indexes as the durable race barrier.
func (s *Store) ReserveAndPutVM(vm domain.VmRecord) error {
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
	if err := s.reserveAndPutVMTx(vm); err != nil {
		return err
	}
	if _, err := s.db.Exec(`COMMIT`); err != nil {
		if isUniqueConflict(err) {
			return &policy.Error{
				Code:    domain.CodeConflict,
				Message: "name or IP reserved/in use",
			}
		}
		return err
	}
	committed = true
	return nil
}

func (s *Store) reserveAndPutVMTx(vm domain.VmRecord) error {
	conflict, err := s.findReservationConflictTx(vm.Name, vm.IP, vm.VmID)
	if err != nil {
		return err
	}
	if conflict != nil {
		return &policy.Error{
			Code:    domain.CodeConflict,
			Message: "name or IP reserved/in use",
			Details: map[string]any{"conflict_vm_id": conflict.VmID},
		}
	}
	if err := s.putVMTx(vm); err != nil {
		if isUniqueConflict(err) {
			return &policy.Error{
				Code:    domain.CodeConflict,
				Message: "name or IP reserved/in use",
			}
		}
		return err
	}
	return nil
}

func (s *Store) GetOperationByClientToken(token string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getOperationByClientTokenLocked(token)
}

func (s *Store) getOperationByClientTokenLocked(token string) (domain.Operation, error) {
	row := s.db.QueryRow(`SELECT operation_id, op_type, vm_id, status, stage, error_code, error_message,
 created_at, updated_at, expected_vm_version, client_token, payload FROM operations WHERE client_token=?`, token)
	return scanOp(row)
}

func (s *Store) GetOperation(id string) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getOperationLocked(id)
}

func (s *Store) getOperationLocked(id string) (domain.Operation, error) {
	row := s.db.QueryRow(`SELECT operation_id, op_type, vm_id, status, stage, error_code, error_message,
 created_at, updated_at, expected_vm_version, client_token, payload FROM operations WHERE operation_id=?`, id)
	return scanOp(row)
}

// OpTransition is a conditional journal update (CAS on status/stage).
// BLOCKED cannot be left via ordinary transitions — recovery is explicit and separate.
type OpTransition struct {
	ExpectStatus domain.OpStatus // required for worker transitions; empty = any non-blocked
	ExpectStage  string          // empty = any stage
	Status       domain.OpStatus
	Stage        string
	ErrCode      string
	ErrMsg       string
	VmID         string
}

// UpdateOperation applies an unconditional field write except BLOCKED is immutable.
// Prefer TransitionOperation for worker host sequences.
func (s *Store) UpdateOperation(
	id string,
	status domain.OpStatus,
	stage, errCode, errMsg, vmID string,
) (domain.Operation, error) {
	return s.TransitionOperation(id, OpTransition{
		Status:  status,
		Stage:   stage,
		ErrCode: errCode,
		ErrMsg:  errMsg,
		VmID:    vmID,
	})
}

// TransitionOperation updates an operation only when ExpectStatus/ExpectStage match (CAS).
func (s *Store) TransitionOperation(id string, t OpTransition) (domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return op, err
	}
	if dedicatedOperation(op.OpType) {
		return op, sgError(domain.CodePolicyDeny, "feature operation requires dedicated atomic journal transitions")
	}
	if op.Status == domain.OpBlocked {
		// Ordinary workers must not revive or clear BLOCKED.
		if t.Status != "" && t.Status != domain.OpBlocked {
			return op, &policy.Error{
				Code:    domain.CodeConflict,
				Message: "blocked operation cannot transition via ordinary worker update",
				Details: map[string]any{"operation_id": id, "status": string(op.Status)},
			}
		}
		if t.Status == "" && t.Stage != "" {
			return op, &policy.Error{
				Code:    domain.CodeConflict,
				Message: "blocked operation stage is immutable via ordinary worker update",
				Details: map[string]any{"operation_id": id},
			}
		}
	}
	if op.Status == domain.OpResolved {
		return op, &policy.Error{
			Code:    domain.CodeConflict,
			Message: "resolved operation cannot transition via ordinary worker update",
			Details: map[string]any{"operation_id": id, "status": string(op.Status)},
		}
	}
	if t.ExpectStatus != "" && op.Status != t.ExpectStatus {
		return op, &policy.Error{
			Code:    domain.CodeOCC,
			Message: "operation status mismatch",
			Details: map[string]any{"expected": string(t.ExpectStatus), "actual": string(op.Status)},
		}
	}
	if t.ExpectStage != "" && op.Stage != t.ExpectStage {
		return op, &policy.Error{
			Code:    domain.CodeOCC,
			Message: "operation stage mismatch",
			Details: map[string]any{"expected": t.ExpectStage, "actual": op.Stage},
		}
	}
	newStatus := op.Status
	if t.Status != "" {
		newStatus = t.Status
	}
	newStage := op.Stage
	if t.Stage != "" {
		newStage = t.Stage
	}
	newErrCode := op.ErrorCode
	if t.ErrCode != "" {
		newErrCode = t.ErrCode
	}
	newErrMsg := op.ErrorMessage
	if t.ErrMsg != "" {
		newErrMsg = t.ErrMsg
	}
	newVmID := op.VmID
	if t.VmID != "" {
		newVmID = t.VmID
	}
	now := float64(time.Now().UnixNano()) / 1e9
	q := `UPDATE operations SET status=?, stage=?, error_code=?, error_message=?, updated_at=?, vm_id=?
WHERE operation_id=? AND status=?`
	args := []any{
		string(newStatus), newStage, nullStr(newErrCode), nullStr(newErrMsg),
		now, nullStr(newVmID), id, string(op.Status),
	}
	if t.ExpectStage != "" {
		q += ` AND stage=?`
		args = append(args, t.ExpectStage)
	}
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return op, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return op, &policy.Error{
			Code:    domain.CodeOCC,
			Message: "operation transition lost race",
			Details: map[string]any{"operation_id": id},
		}
	}
	op.Status = newStatus
	op.Stage = newStage
	op.ErrorCode = newErrCode
	op.ErrorMessage = newErrMsg
	op.VmID = newVmID
	op.UpdatedAt = now
	return op, nil
}

func (s *Store) ListIncompleteOperations() ([]domain.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// resolved/succeeded/failed are terminal — not retried by Reconcile.
	rows, err := s.db.Query(`
SELECT operation_id, op_type, vm_id, status, stage, error_code, error_message,
 created_at, updated_at, expected_vm_version, client_token, payload
FROM operations
WHERE status IN ('pending','running','blocked')
ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Operation
	for rows.Next() {
		op, err := scanOpRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanOpRow(row rowScanner) (domain.Operation, error) {
	var op domain.Operation
	var vmID, errCode, errMsg, tok, payload sql.NullString
	var exp sql.NullInt64
	err := row.Scan(
		&op.OperationID, &op.OpType, &vmID, &op.Status, &op.Stage, &errCode, &errMsg,
		&op.CreatedAt, &op.UpdatedAt, &exp, &tok, &payload,
	)
	if err != nil {
		return op, err
	}
	if vmID.Valid {
		op.VmID = vmID.String
	}
	if errCode.Valid {
		op.ErrorCode = errCode.String
	}
	if errMsg.Valid {
		op.ErrorMessage = errMsg.String
	}
	if exp.Valid {
		v := int(exp.Int64)
		op.ExpectedVmVersion = &v
	}
	if tok.Valid {
		op.ClientToken = tok.String
	}
	if payload.Valid {
		op.Payload = payload.String
	} else {
		op.Payload = "{}"
	}
	return op, nil
}

func scanOp(row *sql.Row) (domain.Operation, error) {
	op, err := scanOpRow(row)
	if err == sql.ErrNoRows {
		return op, &policy.Error{Code: domain.CodeNotFound, Message: "operation not found"}
	}
	return op, err
}

// ForceSchemaVersion is test-only: overwrite schema_meta after open-path migrate.
func ForceSchemaVersion(path string, version int) error {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?)
ON CONFLICT(key) DO UPDATE SET value=excluded.value`, fmt.Sprintf("%d", version))
	return err
}

// ReadSchemaVersion is test/ops helper: reads schema_meta without migrating.
func ReadSchemaVersion(path string) (int, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var value string
	err = db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&value)
	if err != nil {
		return 0, err
	}
	return parseSchemaVersion(value)
}

// RefuseUnlessExactVersion checks schema_meta equals exact (no migrate). Useful for
// version-guarded openers; not a substitute for running a real pinned baseline binary.
func RefuseUnlessExactVersion(path string, exact int) error {
	found, err := ReadSchemaVersion(path)
	if err != nil {
		return err
	}
	if found != exact {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "unsupported schema_version; refuse open",
			Details: map[string]any{"found": found, "supported": exact},
		}
	}
	return nil
}

// BackupConsistent writes a consistent snapshot to dst using SQLite VACUUM INTO.
// Callers must not use sequential copy of db/-wal/-shm without quiescence; this API
// is the supported consistent backup while the source may be in WAL mode.
func (s *Store) BackupConsistent(dst string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dst == "" {
		return fmt.Errorf("backup destination required")
	}
	// VACUUM INTO produces a consistent database file (includes committed WAL pages).
	_, err := s.db.Exec(`VACUUM INTO ?`, dst)
	return err
}

// IntegrityCheck runs SQLite PRAGMA integrity_check. Fail-closed unless the result is "ok".
func (s *Store) IntegrityCheck() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var got string
	if err := s.db.QueryRow(`PRAGMA integrity_check`).Scan(&got); err != nil {
		return err
	}
	if got != "ok" {
		return fmt.Errorf("integrity_check=%s", got)
	}
	return nil
}

// EnableWAL is test/ops helper (journal_mode=WAL).
func (s *Store) EnableWAL() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`PRAGMA journal_mode=WAL`)
	return err
}

// CheckpointWAL runs wal_checkpoint(FULL) under the store lock (exclusive writer).
func (s *Store) CheckpointWAL() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`PRAGMA wal_checkpoint(FULL)`)
	return err
}

// CountOperationsByStatus returns journal op counts keyed by status (bounded enum).
func (s *Store) CountOperationsByStatus() (map[domain.OpStatus]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT status, COUNT(*) FROM operations GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[domain.OpStatus]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[domain.OpStatus(st)] = n
	}
	return out, rows.Err()
}

// CountVMsByState returns managed VM counts keyed by journal state (bounded enum).
func (s *Store) CountVMsByState() (map[domain.VmState]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT state, COUNT(*) FROM vms GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[domain.VmState]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[domain.VmState(st)] = n
	}
	return out, rows.Err()
}

// CountFencedVMs returns VMs with a durable fencing_op_id set.
func (s *Store) CountFencedVMs() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM vms WHERE fencing_op_id IS NOT NULL AND fencing_op_id != ''`).Scan(&n)
	return n, err
}
