// Package domain holds pure identity / lifecycle types shared by policy (G2).
// No host I/O. Not a second runtime writer.
package domain

import "encoding/json"

const QuarantineRetentionSeconds = 86_400
const RetiredDataRetentionSeconds = 120 * 3600
const RetiredDataGCContract = "v2-retired-data-gc"

type RetiredData struct {
	VolumeID       string  `json:"volume_id"`
	IdentitySHA256 string  `json:"identity_sha256"`
	NotBefore      float64 `json:"not_before"`
	Held           bool    `json:"held,omitempty"`
	Collected      bool    `json:"collected,omitempty"`
}

// RetirementRetention is captured at quarantine so a later configuration
// change cannot alter the deadlines of an already retired VM.
type RetirementRetention struct {
	OSSeconds   uint32 `json:"os_seconds"`
	DataSeconds uint32 `json:"data_seconds"`
}

func DefaultRetirementRetention() RetirementRetention {
	return RetirementRetention{OSSeconds: QuarantineRetentionSeconds, DataSeconds: RetiredDataRetentionSeconds}
}

func (r RetirementRetention) Valid() bool {
	return r.OSSeconds > 0 && r.DataSeconds >= r.OSSeconds
}

type VmState string

const (
	VmActive      VmState = "active"
	VmStopped     VmState = "stopped"
	VmQuarantined VmState = "quarantined"
	VmDestroyed   VmState = "destroyed"
)

func ReservationStates() map[VmState]struct{} {
	return map[VmState]struct{}{
		VmActive:      {},
		VmStopped:     {},
		VmQuarantined: {},
	}
}

type OpType string

const (
	OpCreate              OpType = "create"
	OpStart               OpType = "start"
	OpStop                OpType = "stop"
	OpReplaceGeneration   OpType = "replace_generation"
	OpQuarantine          OpType = "quarantine"
	OpRetire              OpType = "retire"
	OpHoldRetiredData     OpType = "hold_retired_data"
	OpReleaseRetiredData  OpType = "release_retired_data"
	OpCollectRetiredData  OpType = "collect_retired_data"
	OpProtectData         OpType = "protect_data"
	OpRestore             OpType = "restore"
	OpGC                  OpType = "gc"
	OpEnroll              OpType = "enroll"
	OpImport              OpType = "import"
	OpBackup              OpType = "backup"
	OpColdRestore         OpType = "cold_restore"
	OpLiveMigrate         OpType = "live_migrate"
	OpColdMigrate         OpType = "cold_migrate"
	OpColdMigrateCleanup  OpType = "cold_migrate_cleanup_source"
	OpColdMigrateRollback OpType = "cold_migrate_rollback"
	OpBridgePort          OpType = "bridge-port"
	OpBackupPort          OpType = "backup-file-port"
	OpGrowDisk            OpType = "grow-disk"
	OpVolume              OpType = "volume"
)

type Volume struct {
	VolumeID      string `json:"volume_id"`
	Path          string `json:"path"`
	Kind          string `json:"kind"`
	DataProtected bool   `json:"data_protected"`
	OwnerVmID     string `json:"owner_vm_id,omitempty"`
	Profile       string `json:"profile,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
}

type VmRecord struct {
	RetiredData         []RetiredData        `json:"retired_data,omitempty"`
	RetirementRetention *RetirementRetention `json:"retirement_retention,omitempty"`

	RetainDataRetirement        bool            `json:"retain_data_retirement,omitempty"`
	RetainDataRetirementVersion int             `json:"retain_data_retirement_version,omitempty"`
	RetainDataInventorySHA256   string          `json:"retain_data_inventory_sha256,omitempty"`
	RetainedDataSHA256          string          `json:"retained_data_sha256,omitempty"`
	NodeID                      string          `json:"node_id,omitempty"`
	ImportedInventory           json.RawMessage `json:"imported_inventory,omitempty"`
	// Retained migration resources remain reserved on their original nodes.
	RetainedImportInventories []json.RawMessage `json:"retained_import_inventories,omitempty"`
	VmID                      string            `json:"vm_id"`
	Name                      string            `json:"name"`
	State                     VmState           `json:"state"`
	DataProtected             bool              `json:"data_protected"`
	IP                        string            `json:"ip,omitempty"`
	ActiveGenerationID        string            `json:"active_generation_id,omitempty"`
	Version                   int               `json:"version"`
	QuarantineStartedAt       *float64          `json:"quarantine_started_at"`
	ReservedName              string            `json:"reserved_name,omitempty"`
	ReservedIP                string            `json:"reserved_ip,omitempty"`
	LibvirtName               string            `json:"libvirt_name,omitempty"`
	LibvirtUUID               string            `json:"libvirt_uuid,omitempty"`
	Mac                       string            `json:"mac,omitempty"`
	DiskGB                    int               `json:"disk_gb,omitempty"`
	MemoryMB                  int               `json:"memory_mb,omitempty"`
	VCPUs                     int               `json:"vcpus,omitempty"`
	SubnetID                  string            `json:"subnet_id,omitempty"`
	BridgePortHash            string            `json:"bridge_port_hash,omitempty"`
	NetworkName               string            `json:"network_name,omitempty"`
	Gateway                   string            `json:"gateway,omitempty"`
	DNSServers                []string          `json:"dns_servers,omitempty"`
	Volumes                   []Volume          `json:"volumes"`
	Generations               []Generation      `json:"generations"`
}

func (v VmRecord) EffectiveRetirementRetention() RetirementRetention {
	if v.RetirementRetention != nil {
		return *v.RetirementRetention
	}
	return DefaultRetirementRetention()
}

// ReservationView is a pure identity snapshot for name/IP reuse checks.
type ReservationView struct {
	VmID         string  `json:"vm_id"`
	Name         string  `json:"name"`
	State        VmState `json:"state"`
	ReservedName string  `json:"reserved_name,omitempty"`
	IP           string  `json:"ip,omitempty"`
	ReservedIP   string  `json:"reserved_ip,omitempty"`
}

type OpStatus string

const (
	OpPending   OpStatus = "pending"
	OpRunning   OpStatus = "running"
	OpSucceeded OpStatus = "succeeded"
	OpFailed    OpStatus = "failed"
	OpBlocked   OpStatus = "blocked"
	// OpResolved is terminal after explicit observed-no-cutover recovery.
	// It is not "never mutated": ACPI/host may have run; journal/error stay.
	OpResolved OpStatus = "resolved"
)

type Generation struct {
	GenerationID string `json:"generation_id"`
	ImageDigest  string `json:"image_digest"`
	ConfigHash   string `json:"config_hash"`
	Active       bool   `json:"active"`
}

type Operation struct {
	OperationID       string   `json:"operation_id"`
	OpType            OpType   `json:"op_type"`
	VmID              string   `json:"vm_id,omitempty"`
	Status            OpStatus `json:"status"`
	Stage             string   `json:"stage"`
	ErrorCode         string   `json:"error_code,omitempty"`
	ErrorMessage      string   `json:"error_message,omitempty"`
	CreatedAt         float64  `json:"created_at"`
	UpdatedAt         float64  `json:"updated_at"`
	ExpectedVmVersion *int     `json:"expected_vm_version,omitempty"`
	ClientToken       string   `json:"client_token,omitempty"`
	Payload           string   `json:"payload,omitempty"` // durable intent JSON
}

type Code string

const (
	CodeOK            Code = "ok"
	CodeNotFound      Code = "not_found"
	CodeConflict      Code = "conflict"
	CodeDataProtected Code = "data_protected"
	CodePolicyDeny    Code = "policy_deny"
	CodeUnknownState  Code = "unknown_state"
	CodeForeign       Code = "foreign_resource"
	CodeUsage         Code = "usage"
	CodeOCC           Code = "occ_conflict"
	CodeInternal      Code = "internal_error"
	CodeOwnership     Code = "ownership_failed"
	CodeStorageFull   Code = "storage_full"
)

// SchemaVersion is the ordinary journal format (G3+fencing/reservation indexes).
const SchemaVersion = 2

// SecurityGroupSchemaVersion fences journals containing SG/IPAM history from
// older schema2 writers. Ordinary journals keep their rollback compatibility.
const SecurityGroupSchemaVersion = 3

// LiveMigrationSchemaVersion fences retained live intent/recovery history.
// Ordinary and SG-only journals keep their existing markers until admission.
const LiveMigrationSchemaVersion = 4

// MinSchemaVersion that can be auto-upgraded to SchemaVersion without data loss.
const MinSchemaVersion = 1
