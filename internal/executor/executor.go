// Package executor is the G4 durable journal executor (fake host first).
// Not a live dual writer: tests use independent synthetic DBs only.
package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
)

var reconcileBlockStages = map[string]struct{}{
	"deleting_paths": {}, "gc_erase": {}, "host_stop": {}, "host_confirm_shutoff": {},
	"host_start": {}, "host_confirm_running": {}, "host_provision": {},
	"host_provision_replace": {}, "cutover": {}, "stop_detach": {}, "storage_admit": {},
	"persist": {}, "quarantine": {}, "restore": {}, "backup_port_apply": {},
}

type Executor struct {
	SSHAccess                       *ProjectSSHAccess
	HostShutdownProofs              HostShutdownProofReader
	HostShutdownProgress            func(phase string, index, total int, name string)
	HostShutdownReadiness           func(context.Context, domain.VmRecord) error
	VMBridgePorts                   map[string]*BridgePortRuntime
	BridgePort                      *BridgePortRuntime
	BackupPort                      *BackupPortRuntime
	ProjectNetwork                  ProjectNetworkBackend
	SecurityGroupScope              *securitygroup.ServerProfile
	StaticIPGrants                  []securitygroup.IPGrant
	IPReservationPorts              IPReservationPortReader
	SecurityGroupPorts              SecurityGroupPortReader
	SecurityGroupKernel             SecurityGroupKernelRuntime
	SecurityGroupLinks              SecurityGroupLinkRuntime
	SecurityGroupColdLinks          SecurityGroupLinkRuntime
	SecurityGroupColdGrant          *securitygroup.LinkColdProfile
	ConfiguredBootPolicy            ConfiguredBootPolicy
	AllowBootPolicyUUID             map[string]struct{}
	adoptionNames                   map[string]string
	ConfiguredCopy                  ConfiguredCopy
	AllowPrepareCopyUUID            map[string]struct{}
	ConfiguredSeedRotation          ConfiguredSeedRotation
	ConfiguredCopyNetwork           ConfiguredCopyNetwork
	AllowCopyNetworkUUID            map[string]struct{}
	ConfiguredGuestMaintenance      ConfiguredGuestMaintenance
	ConfiguredGuestNetwork          ConfiguredGuestNetwork
	GuestDNS                        GuestDNSBackend
	AllowGuestNetworkUUID           map[string]struct{}
	AllowGuestMaintenanceUUID       map[string]struct{}
	AllowSeedRotationUUID           map[string]struct{}
	ColdRecoveryDestination         *store.RestoreRecoveryDestination
	ColdRecoveryInputs              ColdRecoveryInputProvider
	ColdRecoverySourceSealer        ColdRecoverySourceSealer
	AllowRecoverySourceHandoffUUID  map[string]struct{}
	ColdRecoveryRetainedTarget      ColdRecoveryRetainedTargetProvider
	ColdRecoveryRetainedOperationID string
	AllowRecoveryRetainedTargetUUID map[string]struct{}
	ColdRecoveryTarget              ColdRecoveryTargetProvider
	ColdRecoveryTransfer            ColdRecoveryTransferProvider
	ColdRecoveryDefinition          ColdRecoveryDefinitionProvider
	ColdRecoveryResolver            ColdRecoveryResolutionProvider

	// ImportSource exposes read-only discovery; nil refuses preview.
	ImportSource          *importvm.Source
	ProjectTransferLookup func(uuid string) (name, state string, err error)
	Store                 *store.Store
	Policy                *policy.Policy
	Host                  host.Runtime
	PowerNodes            PowerNodeResolver
	Clock                 func() float64

	// Storage is optional create-time admission (nil = admit).
	Storage StorageAdmission

	// Provisioner is optional disposable create/replace (nil = journal-only create).
	Provisioner provisioner.Disposable

	// GCRoot bounds GC path preflight / erase (product: ssd-root). Required when Host!=nil.
	GCRoot string
	// LockNativeGC serializes preflight and disk effects across owners on a native host.
	LockNativeGC func() (func(), error)

	// FaultHold is an optional test/harness hook (multiprocess SIGKILL).
	// Stages: before_host_start | before_host_stop | before_host_provision |
	// after_host_effect | before_db_commit | before_gc_erase.
	// Must not be used as a product extension point.
	FaultHold func(stage string)

	// DenyHostMutate refuses create/start/stop/replace/quarantine/restore/gc
	// before journal or host effects. Empty inventory is not this gate.
	DenyHostMutate bool

	// AllowHostMutateUUID, when DenyHostMutate is true, permits start/stop
	// only when the loaded record's LibvirtUUID is listed. EnrollExisting
	// also accepts this map for back-compat, but prefer AllowEnrollUUID when
	// journal-only admit must not open start/stop. Create, GC, replace,
	// quarantine, and restore stay denied. Empty/nil denies start/stop.
	// Not a global unlock.
	AllowHostMutateUUID map[string]struct{}

	// AllowEnrollUUID, when DenyHostMutate is true, permits EnrollExisting
	// for listed physical UUIDs without enabling start/stop. Empty/nil does
	// not admit unless AllowHostMutateUUID also lists the UUID.
	AllowEnrollUUID map[string]struct{}

	// AllowColdMigrateUUID is a separate physical-UUID grant for retained-source,
	// configured-node migration only. It grants no power, enroll or disk cleanup.
	// DenyHostMutate still denies all unrelated mutations; runtime gates also apply.
	AllowColdMigrateUUID map[string]struct{}

	// Live migration requires its OWN explicit UUID grant and qualified provider.
	// Cold/power grants never enable live effects; nil remains closed.
	AllowLiveMigrateUUID map[string]struct{}
	LiveMigration        *LiveMigrationController

	// Backup is a separate explicit grant. Power/migration grants do not enable
	// data capture; nil collector remains closed, including native daemon.
	AllowColdBackupUUID     map[string]struct{}
	ColdBackupCollector     ColdBackupCollector
	ColdBackupAbortVerifier func(context.Context, store.BackupBinding) (store.BackupAbortProof, error)

	// Cold restore phases require their own UUID grant and explicit providers.
	AllowColdRestoreUUID map[string]struct{}
	ColdRestoreArtifacts ColdRestoreArtifactProvider
	ColdRestoreResolver  ColdRestoreResolutionProvider

	// Private read-only result verification has its own grant; metadata leases
	// and power/backup grants do not enable it. No native/runtime wiring yet.
	AllowPolicyOutcomeUUID map[string]struct{}
	BackupPolicyOutcomes   BackupPolicyOutcomeProvider
	// Private checkpoint/transport IO; never implied by read-only outcome grant.
	AllowPolicyPublishUUID map[string]struct{}
	BackupPolicyPublisher  BackupPolicyPublisher
	// Private owned capture also needs the independent cold-backup grant and
	// collector. Metadata/outcome/power grants alone never start capture IO.
	AllowPolicyCaptureUUID map[string]struct{}
	// Private owned active capture requires this AND ordinary host/backup grants.
	AllowPolicyPowerUUID map[string]struct{}
	// Separate private managed-boot grant; never implied by ordinary boot/power.
	AllowPolicyBootUUID     map[string]struct{}
	AllowPolicyRecoveryUUID map[string]struct{}
	// Explicit immutable one-job or finite-window runtime; default grants refuse.
	AllowPolicyRunUUID   map[string]struct{}
	BackupPolicyRuntime  *BackupPolicyRuntimeConfig
	BackupPolicySchedule *BackupPolicyScheduleConfig
	// Metadata-only unknown resolution, default closed and no public wiring.
	AllowPolicyMetadataResolveUUID map[string]struct{}

	// ColdMigrateProbe optional injected snapshot for cold migrate preflight (tests/lab).
	ColdMigrateProbe                 ColdMigrateProbe
	ColdMigrateDefinitionFactory     ColdMigrateDefinitionFactory
	ColdMigrateDefinitionSourceGuard ColdMigrateDefinitionSourceGuard
	// Nodes is an explicit operator binding, never a request-supplied endpoint.
	ColdMigrateNodes       *ColdMigrateNodeConfig
	ColdMigrateCopyFactory ColdMigrateCopyFactory
	// Live daemon refuses execution until remote transfer and durable cutover are wired.
	// Offline harnesses retain their separately injected transports.
	ColdMigrateRuntimeDisabled bool

	// ColdMigrateTransport optional injectable copy/verify/define (tests use MemoryColdMigrateTransport).
	ColdMigrateTransport ColdMigrateTransport

	// ColdMigrateXMLProvider optional inactive domain XML for PlanColdMigrate discovery.
	ColdMigrateXMLProvider ColdMigrateXMLProvider

	// liveOps tracks in-process owners of host sequences (best-effort liveness).
	// Durable fence + BLOCKED status remain the cross-process exclusion.
	liveMu  sync.Mutex
	liveOps map[string]struct{}
}

func New(st *store.Store, pol *policy.Policy, rt host.Runtime) *Executor {
	if pol == nil {
		pol = policy.New(func() float64 { return float64(time.Now().UnixNano()) / 1e9 })
	}
	return &Executor{
		Store:   st,
		Policy:  pol,
		Host:    rt,
		Clock:   pol.Clock,
		liveOps: map[string]struct{}{},
	}
}

var allowUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ParseAllowHostMutateUUID(s string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(s))
	if !allowUUIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid allow-host-mutate-uuid")
	}
	return id, nil
}

func denyHostMutateErr() error {
	return &policy.Error{
		Code:    domain.CodePolicyDeny,
		Message: "host mutations disabled",
	}
}

func (e *Executor) denyIfHostMutate() error {
	if e == nil || !e.DenyHostMutate {
		return nil
	}
	return denyHostMutateErr()
}

func (e *Executor) denyIfHostMutateVM(vm domain.VmRecord) error {
	if e == nil || !e.DenyHostMutate {
		return nil
	}
	phys, err := ParseAllowHostMutateUUID(vm.LibvirtUUID)
	if err != nil || (len(e.adoptionNames) != 0 && !e.enrollmentNameAllowed(phys, vm.Name)) {
		return denyHostMutateErr()
	}
	if e.AllowHostMutateUUID != nil {
		if _, ok := e.AllowHostMutateUUID[phys]; ok {
			return nil
		}
	}
	return denyHostMutateErr()
}

func (e *Executor) loadAndDenyHostMutate(vmID string) (domain.VmRecord, error) {
	vm, err := e.loadPowerVM(vmID)
	if err != nil {
		return vm, err
	}
	// Disk/XML paths remain local-only. Remote power routing is not permission
	// to run local GC/replace/quarantine against another node's inventory.
	if vm.NodeID != "" && (e.ImportSource == nil || e.ImportSource.NodeID != vm.NodeID) {
		return domain.VmRecord{}, migrationOwnershipError("local mutation VM belongs to another node")
	}
	return vm, nil
}

func (e *Executor) loadPowerVM(vmID string) (domain.VmRecord, error) {
	if e != nil && e.DenyHostMutate && len(e.AllowHostMutateUUID) == 0 {
		return domain.VmRecord{}, denyHostMutateErr()
	}
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return domain.VmRecord{}, err
	}
	if err := e.denyIfHostMutateVM(vm); err != nil {
		return domain.VmRecord{}, err
	}
	return vm, nil
}

// denyIfDiskXMLMutate refuses GC/replace/quarantine/restore under deny-host,
// including an allowlisted demo UUID. Those routes undefine, erase OS files
// under GCRoot, or write a new generation disk.
func (e *Executor) denyIfDiskXMLMutate() error {
	if e == nil || !e.DenyHostMutate {
		return nil
	}
	return denyHostMutateErr()
}

func (e *Executor) beginLive(opID string) {
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[opID] = struct{}{}
}

func (e *Executor) endLive(opID string) {
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	delete(e.liveOps, opID)
}

func (e *Executor) isLive(opID string) bool {
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	_, ok := e.liveOps[opID]
	return ok
}

func (e *Executor) Reconcile() ([]domain.Operation, error) {
	ops, err := e.Store.ListIncompleteOperations()
	if err != nil {
		return nil, err
	}
	var out []domain.Operation
	for _, op := range ops {
		if op.OpType == store.OpEraseSSDData || op.OpType == domain.OpCollectRetiredData {
			// The scheduled GC reconciles the original fenced path without
			// dispatching work for any other authority or filename.
			out = append(out, op)
			continue
		}
		if op.OpType == store.OpProjectPortRecovery {
			if op.Status == domain.OpRunning && !e.isLive(op.OperationID) {
				updated, err := e.Store.BlockProjectPortRecovery(op.OperationID)
				if err != nil {
					return out, err
				}
				out = append(out, updated)
			} else {
				out = append(out, op)
			}
			continue
		}
		if op.OpType == store.OpSecurityGroupLink {
			if op.Status == domain.OpRunning && !e.isLive(op.OperationID) {
				updated, err := e.Store.BlockSecurityGroupLink(op.OperationID)
				if err != nil {
					return out, err
				}
				out = append(out, updated)
			} else {
				out = append(out, op)
			}
			continue
		}

		if op.OpType == store.OpSecurityGroup {
			if op.Status == domain.OpRunning && !e.isLive(op.OperationID) {
				updated, err := e.Store.BlockSecurityGroups(op.OperationID, "SG worker lost; observe original intent, no automatic dispatch")
				if err != nil {
					return out, err
				}
				out = append(out, updated)
			} else {
				out = append(out, op)
			}
			continue
		}
		if op.OpType == store.OpBootPolicy {
			if op.Status == domain.OpRunning && !e.isLive(op.OperationID) {
				updated, err := e.Store.BlockClaimedKeepFence(op.OperationID, op.VmID, "boot_policy", string(domain.CodeUnknownState), "boot policy worker lost; original-intent resume required")
				if err != nil {
					return out, err
				}
				out = append(out, updated)
			} else {
				out = append(out, op)
			}
			continue
		}
		if op.OpType == store.OpGuestNetwork && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockClaimedKeepFence(op.OperationID, op.VmID, "guest_network", string(domain.CodeUnknownState), "guest network worker lost; original-intent recovery required")
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == store.OpGuestMaintenance && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockClaimedKeepFence(op.OperationID, op.VmID, "guest_maintenance", string(domain.CodeUnknownState), "guest worker lost; original-intent recovery required")
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == store.OpCopyNetwork && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockClaimedKeepFence(op.OperationID, op.VmID, "copy_network", string(domain.CodeUnknownState), "copy network worker lost; original-intent recovery required")
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == store.OpSeedRotation && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockClaimedKeepFence(op.OperationID, op.VmID, "seed_rotation", string(domain.CodeUnknownState), "seed worker lost; original-intent recovery required")
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == store.OpPrepareCopy && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockCopy(op.OperationID)
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == store.OpBackupPolicySlot && (op.Status == domain.OpPending || op.Status == domain.OpRunning) {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockBackupPolicySlot(op.OperationID)
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == domain.OpColdRestore && op.Stage == store.RecoveryRetainingTarget && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			if err := e.Store.BlockRecoveryRetainedTarget(op.OperationID); err != nil {
				return out, err
			}
			updated, err := e.Store.GetOperation(op.OperationID)
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == domain.OpColdRestore && op.Stage == store.RecoveryResolving && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, e2 := e.Store.BlockRecoveryResolution(op.OperationID)
			if e2 != nil {
				return out, e2
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == domain.OpColdRestore && (op.Stage == store.RestoreSourceClaimed || op.Stage == store.RestoreResolving) && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockColdRestore(op.OperationID)
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == domain.OpBackup && op.Stage == store.BackupSourceClaimed && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockColdBackup(op.OperationID)
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == domain.OpColdMigrateRollback && op.Stage == store.MigrationRollbackPrepared && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockMigrationRollback(op.OperationID)
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.OpType == domain.OpColdMigrate && op.Stage == store.MigrationPrepared && op.Status == domain.OpRunning {
			if e.isLive(op.OperationID) {
				out = append(out, op)
				continue
			}
			updated, err := e.Store.BlockMigrationPreparation(op.OperationID)
			if err != nil {
				return out, err
			}
			out = append(out, updated)
			continue
		}
		if op.Status == domain.OpRunning {
			if _, block := reconcileBlockStages[op.Stage]; block {
				// Live owner still executing host sequence — do not interfere.
				if e.isLive(op.OperationID) {
					out = append(out, op)
					continue
				}
				// Unknown outcome after restart: BLOCKED while keeping durable fence.
				// Never ReleaseVMClaim here — mutation stays forbidden until proven recovery.
				updated, err := e.Store.BlockClaimedKeepFence(
					op.OperationID,
					op.VmID,
					"reconcile_unknown",
					string(domain.CodeUnknownState),
					"restart during host/destructive stage; claim retained until proven recovery",
				)
				if err != nil {
					return out, err
				}
				out = append(out, updated)
				continue
			}
		}
		out = append(out, op)
	}
	return out, nil
}

type CreateSpec struct {
	Name              string
	IP                string
	MAC               string
	ImageDigest       string
	ConfigHash        string
	DataProtected     bool
	DataVolumePath    string
	ClientToken       string
	DiskGB            int
	MemoryMB          int
	VCPUs             int
	DataDiskGB        int
	SubnetID          string
	NetworkName       string
	Gateway           string
	SSHAuthorizedKeys []string
	DNSServers        []string
	StartStopped      bool
}

func createIntentPayload(spec CreateSpec) (string, error) {
	intent := map[string]any{
		"name":             spec.Name,
		"ip":               spec.IP,
		"image_digest":     spec.ImageDigest,
		"config_hash":      spec.ConfigHash,
		"data_protected":   spec.DataProtected,
		"data_volume_path": spec.DataVolumePath,
	}
	if spec.SSHAuthorizedKeys != nil {
		intent["seed_profile"] = "ansible-ed25519-v1"
		intent["ssh_authorized_keys"] = spec.SSHAuthorizedKeys
		intent["mac"] = spec.MAC
		intent["disk_gb"] = spec.DiskGB
		intent["memory_mb"] = spec.MemoryMB
		intent["vcpus"] = spec.VCPUs
		intent["data_disk_gb"] = spec.DataDiskGB
		intent["network_name"] = spec.NetworkName
		intent["gateway"] = spec.Gateway
	}
	if len(spec.DNSServers) > 0 {
		intent["dns_servers"] = spec.DNSServers
	}
	if spec.SubnetID != "" {
		intent["subnet_id"] = spec.SubnetID
	}
	if spec.StartStopped {
		intent["start_stopped"] = true
	}
	b, err := json.Marshal(intent)
	return string(b), err
}

func (e *Executor) CreateVM(spec CreateSpec) (domain.Operation, domain.VmRecord, error) {
	return e.CreateVMContext(context.Background(), spec)
}

func (e *Executor) CreateVMContext(ctx context.Context, spec CreateSpec) (domain.Operation, domain.VmRecord, error) {
	return e.createVMContext(ctx, spec, false)
}

// resumePreparedSubnet is used by the serialized managed PostgreSQL worker.
// The subnet definition receipt ends the pre-dispatch window atomically.
func (e *Executor) createVMContext(ctx context.Context, spec CreateSpec, resumePreparedSubnet bool) (domain.Operation, domain.VmRecord, error) {
	if err := e.denyIfHostMutate(); err != nil {
		return domain.Operation{}, domain.VmRecord{}, err
	}
	if err := provisioner.ValidateDNSServers(spec.DNSServers); err != nil {
		return domain.Operation{}, domain.VmRecord{}, err
	}
	if len(spec.DNSServers) > 0 && spec.SSHAuthorizedKeys == nil {
		return domain.Operation{}, domain.VmRecord{}, fmt.Errorf("DNS servers require managed SSH seed")
	}
	if spec.SSHAuthorizedKeys != nil {
		if len(spec.SSHAuthorizedKeys) == 0 && e.SSHAccess == nil {
			return domain.Operation{}, domain.VmRecord{}, fmt.Errorf("project SSH seed unavailable")
		}
		if err := normalizeCreateSeed(&spec); err != nil {
			return domain.Operation{}, domain.VmRecord{}, err
		}
	}
	payload, err := createIntentPayload(spec)
	if err != nil {
		return domain.Operation{}, domain.VmRecord{}, err
	}
	var subnetBackend ProjectSubnetVMBackend
	if spec.SubnetID != "" {
		subnetBackend, _ = e.ProjectNetwork.(ProjectSubnetVMBackend)
		if !e.ProjectSubnetVMConfigured() {
			return domain.Operation{}, domain.VmRecord{}, &policy.Error{Code: domain.CodePolicyDeny, Message: "project subnet VM backend required"}
		}
		unlock, err := subnetBackend.LockProjectNetwork(ctx)
		if err != nil {
			return domain.Operation{}, domain.VmRecord{}, err
		}
		defer unlock()
	}
	op, reused, err := e.Store.CreateOperation(domain.OpCreate, "", "create", spec.ClientToken, payload, nil)
	if err != nil {
		return op, domain.VmRecord{}, err
	}
	if reused {
		if op.Status == domain.OpSucceeded && op.VmID != "" {
			vm, gerr := e.Store.GetVM(op.VmID)
			return op, vm, gerr
		}
		prepared := (op.Status == domain.OpPending && op.Stage == "create") ||
			(op.Status == domain.OpRunning && op.Stage == "storage_admit")
		if !resumePreparedSubnet || subnetBackend == nil || !prepared {
			return op, domain.VmRecord{}, &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "idempotent create still in flight; retry later",
				Details: map[string]any{"operation_id": op.OperationID, "status": string(op.Status)},
			}
		}
	}
	var subnet store.ProjectSubnetLease
	if subnetBackend != nil {
		subnet, err = e.Store.ProjectSubnetLease(op.OperationID)
		if err != nil {
			return op, domain.VmRecord{}, err
		}
		if err := subnetBackend.ValidateProjectSubnet(ctx, subnet); err != nil {
			return e.failCreate(op.OperationID, err)
		}
	}
	if op.Stage != "storage_admit" {
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "storage_admit", "", "", "")
		if err != nil {
			return op, domain.VmRecord{}, err
		}
	}
	diskGB := 10
	if spec.DiskGB > 0 {
		diskGB = spec.DiskGB
	}
	if spec.DataDiskGB < 0 || diskGB > int(^uint(0)>>1)-spec.DataDiskGB {
		return e.failCreate(op.OperationID, &policy.Error{Code: domain.CodeUsage, Message: "invalid combined OS/DATA allocation"})
	}
	if e.Storage != nil {
		if err := e.Storage.AssertCanAllocate(diskGB+spec.DataDiskGB, spec.Name); err != nil {
			op, _ = e.failOp(op.OperationID, err)
			return op, domain.VmRecord{}, err
		}
	}
	if subnetBackend != nil {
		return e.createProjectSubnetVM(ctx, op, spec, subnet, diskGB, subnetBackend)
	}
	genID := fmt.Sprintf("gen-%d", time.Now().UnixNano())
	libvirtUUID := ""
	state := domain.VmStopped
	var provDetails map[string]any
	if e.Provisioner != nil {
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "host_provision", "", "", "")
		if err != nil {
			return op, domain.VmRecord{}, err
		}
		e.beginLive(op.OperationID)
		defer e.endLive(op.OperationID)
		if e.FaultHold != nil {
			e.FaultHold("before_host_provision")
		}
		pspec := provisioner.Spec{
			Name: spec.Name, IP: spec.IP, MAC: spec.MAC,
			GuestHostname: e.Store.GuestHostname(spec.Name),
			ImageDigest:   spec.ImageDigest, ConfigHash: spec.ConfigHash,
			GenerationID: genID,
			DiskGB:       diskGB, MemoryMB: spec.MemoryMB, VCPUs: spec.VCPUs,
			DataDiskGB: spec.DataDiskGB, NetworkName: spec.NetworkName, Gateway: spec.Gateway,
			IPv4PrefixBits:    e.Store.ProjectIPv4PrefixBits(),
			SSHAuthorizedKeys: append([]string(nil), spec.SSHAuthorizedKeys...), DNSServers: append([]string(nil), spec.DNSServers...), StartStopped: spec.StartStopped,
		}
		if pspec.MAC == "" {
			return e.failCreate(op.OperationID, &policy.Error{
				Code: domain.CodeUsage, Message: "mac required when provisioning",
			})
		}
		if pspec.IP == "" {
			return e.failCreate(op.OperationID, &policy.Error{
				Code: domain.CodeUsage, Message: "ip required when provisioning",
			})
		}
		res, perr := e.Provisioner.Create(pspec)
		if perr != nil {
			return e.failCreate(op.OperationID, perr)
		}
		provDetails = res.Details
		if u, _ := res.Details["uuid"].(string); u != "" {
			libvirtUUID = u
		}
		if e.FaultHold != nil {
			e.FaultHold("after_host_effect")
		}
		if e.Host != nil {
			if f, ok := e.Host.(*host.Fake); ok {
				fakeState := "running"
				if spec.StartStopped {
					fakeState = "shutoff"
				}
				f.Domains[spec.Name] = host.Snapshot{Name: spec.Name, State: fakeState, UUID: libvirtUUID}
			}
			stage := "host_confirm_running"
			if spec.StartStopped {
				stage = "host_confirm_stopped"
			}
			op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, stage, "", "", "")
			if err != nil {
				return op, domain.VmRecord{}, err
			}
			var snap host.Snapshot
			var herr error
			if spec.StartStopped {
				snap, herr = e.Host.WaitShutoff(spec.Name, libvirtUUID)
			} else {
				snap, herr = e.Host.WaitRunning(spec.Name, libvirtUUID)
			}
			if herr != nil {
				return e.failCreate(op.OperationID, herr)
			}
			if snap.UUID != "" {
				libvirtUUID = snap.UUID
			}
			if !spec.StartStopped {
				state = domain.VmActive
			}
		}
	}
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "persist", "", "", "")
	if err != nil {
		return op, domain.VmRecord{}, err
	}
	vmID := fmt.Sprintf("vm-%d", time.Now().UnixNano())
	if libvirtUUID == "" {
		libvirtUUID = vmID
	}
	vm := domain.VmRecord{
		VmID:               vmID,
		Name:               spec.Name,
		State:              state,
		IP:                 spec.IP,
		Mac:                spec.MAC,
		Version:            1,
		DataProtected:      spec.DataProtected,
		ActiveGenerationID: genID,
		DiskGB:             diskGB,
		MemoryMB:           spec.MemoryMB,
		VCPUs:              spec.VCPUs,
		SubnetID:           spec.SubnetID,
		NetworkName:        spec.NetworkName,
		Gateway:            spec.Gateway,
		DNSServers:         append([]string(nil), spec.DNSServers...),
		LibvirtUUID:        libvirtUUID,
		Generations: []domain.Generation{{
			GenerationID: genID, ImageDigest: spec.ImageDigest, ConfigHash: spec.ConfigHash, Active: true,
		}},
	}
	vm.Volumes = volumesFromProvision(vmID, genID, spec, provDetails)
	// Hold only on provisioned create (journal-only/unit paths keep Start hold semantics).
	if e.Provisioner != nil && e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	if err := e.Store.ReserveAndPutVM(vm); err != nil {
		op, _ = e.failOp(op.OperationID, err)
		return op, vm, err
	}
	if e.Host != nil {
		if f, ok := e.Host.(*host.Fake); ok {
			st := "shutoff"
			if state == domain.VmActive {
				st = "running"
			}
			f.Domains[spec.Name] = host.Snapshot{Name: spec.Name, State: st, UUID: vm.LibvirtUUID}
		}
	}
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpSucceeded, "done", "", "", vmID)
	return op, vm, err
}

func volumesFromProvision(vmID, genID string, spec CreateSpec, details map[string]any) []domain.Volume {
	var vols []domain.Volume
	if details != nil {
		if disk, _ := details["disk"].(string); disk != "" {
			vols = append(vols, domain.Volume{
				VolumeID: genID + "-os", Path: disk, Kind: "generation", OwnerVmID: vmID,
			})
		}
		if seed, _ := details["seed"].(string); seed != "" {
			vols = append(vols, domain.Volume{
				VolumeID: genID + "-seed", Path: seed, Kind: "seed", OwnerVmID: vmID,
			})
		}
		if data, _ := details["data"].(string); data != "" {
			vols = append(vols, domain.Volume{
				VolumeID: "data-1", Path: data, Kind: "data",
				DataProtected: spec.DataProtected, OwnerVmID: vmID,
			})
		}
	}
	if spec.DataVolumePath != "" {
		found := false
		for _, v := range vols {
			if v.Kind == "data" {
				found = true
				break
			}
		}
		if !found {
			vols = append(vols, domain.Volume{
				VolumeID: "data-1", Path: spec.DataVolumePath, Kind: "data",
				DataProtected: spec.DataProtected, OwnerVmID: vmID,
			})
		}
	}
	return vols
}

func (e *Executor) failCreate(id string, err error) (domain.Operation, domain.VmRecord, error) {
	op, ferr := e.failOp(id, err)
	return op, domain.VmRecord{}, ferr
}

func (e *Executor) Quarantine(vmID string, expectedVersion int, clientToken string) (domain.Operation, error) {
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	ctx := context.Background()
	subnet, unlock, err := e.lockProjectPower(ctx, vm, nil)
	if err != nil {
		return domain.Operation{}, err
	}
	defer unlock()
	payload, err := powerIntentPayload(expectedVersion)
	if err != nil {
		return domain.Operation{}, err
	}
	op, reused, err := e.Store.CreateOperation(domain.OpQuarantine, vmID, "quarantine", clientToken, payload, &expectedVersion)
	if err != nil {
		return op, err
	}
	if reused {
		return idempotentReplay(op, "quarantine")
	}
	if err := e.Policy.AssertCanQuarantine(vm); err != nil {
		return e.failOp(op.OperationID, err)
	}
	if subnet != nil {
		if err := e.Store.CheckProjectNetworkIdle(); err != nil {
			return e.failOp(op.OperationID, err)
		}
		if err := subnet.ObserveProjectPower(ctx, vm, vm.State == domain.VmActive); err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "quarantine", "", "", vmID)
	if err != nil {
		return op, err
	}
	if err := e.Store.ClaimVMOp(vmID, op.OperationID, expectedVersion); err != nil {
		return e.failOp(op.OperationID, err)
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)

	if e.Host != nil {
		expectUUID := vm.LibvirtUUID
		if expectUUID == "" {
			return e.failOp(op.OperationID, &policy.Error{
				Code: domain.CodeOwnership, Message: "libvirt uuid required before host mutate",
			})
		}
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "host_stop", "", "", vmID)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		if e.FaultHold != nil {
			e.FaultHold("before_host_stop")
		}
		if subnet != nil && vm.State == domain.VmActive {
			if err := subnet.ConfigureProjectPort(ctx, vm, false); err != nil {
				return e.ambiguousOutcome(op.OperationID, vmID, err)
			}
		}
		if _, err := e.Host.Stop(vm.Name, expectUUID); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "host_confirm_shutoff", "", "", vmID)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		snap, err := e.waitShutoffOrForce(vm.Name, expectUUID)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		if snap.UUID != "" {
			vm.LibvirtUUID = snap.UUID
		}
		if e.FaultHold != nil {
			e.FaultHold("after_host_effect")
		}
	} else {
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "stop_detach", "", "", vmID)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if subnet != nil {
		if err := subnet.ObserveProjectPower(ctx, vm, false); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	now := e.Clock()
	vm.State = domain.VmQuarantined
	vm.QuarantineStartedAt = &now
	vm.ReservedName = vm.Name
	vm.ReservedIP = vm.IP
	if e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	_, op, err = e.Store.CompleteClaimedOp(vm, expectedVersion, op.OperationID)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	return op, nil
}

func (e *Executor) Restore(vmID string, expectedVersion int, clientToken string) (domain.Operation, error) {
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	payload, err := powerIntentPayload(expectedVersion)
	if err != nil {
		return domain.Operation{}, err
	}
	op, reused, err := e.Store.CreateOperation(domain.OpRestore, vmID, "restore", clientToken, payload, &expectedVersion)
	if err != nil {
		return op, err
	}
	if reused && !(vm.RetainDataRetirement && op.Status == domain.OpPending && vm.Version == expectedVersion) {
		return idempotentReplay(op, "restore")
	}
	if vm.RetainDataRetirement {
		return e.changeRetirement(vm, op, expectedVersion, false)
	}
	if err := e.Policy.AssertOpAllowed(domain.OpRestore, vm); err != nil {
		return e.failOp(op.OperationID, err)
	}
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "restore", "", "", vmID)
	if err != nil {
		return op, err
	}
	if err := e.Store.ClaimVMOp(vmID, op.OperationID, expectedVersion); err != nil {
		return e.failOp(op.OperationID, err)
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)

	vm.QuarantineStartedAt = nil
	vm.ReservedName = ""
	vm.ReservedIP = ""
	if e.Host != nil {
		expectUUID := vm.LibvirtUUID
		if expectUUID == "" {
			return e.failOp(op.OperationID, &policy.Error{
				Code: domain.CodeOwnership, Message: "libvirt uuid required before host mutate",
			})
		}
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "host_start", "", "", vmID)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		if e.FaultHold != nil {
			e.FaultHold("before_host_start")
		}
		if _, err := e.Host.Start(vm.Name, expectUUID); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "host_confirm_running", "", "", vmID)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		snap, err := e.Host.WaitRunning(vm.Name, expectUUID)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		if snap.UUID != "" {
			vm.LibvirtUUID = snap.UUID
		}
		vm.State = domain.VmActive
		if e.FaultHold != nil {
			e.FaultHold("after_host_effect")
		}
	} else {
		vm.State = domain.VmStopped
	}
	if e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	_, op, err = e.Store.CompleteClaimedOp(vm, expectedVersion, op.OperationID)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	return op, nil
}

func (e *Executor) GCIfDue(vmID string, expectedVersion int, clientToken string) (domain.Operation, error) {
	return e.collectRetiredVM(vmID, expectedVersion, clientToken, time.Time{})
}

func (e *Executor) collectRetiredVM(vmID string, expectedVersion int, clientToken string, until time.Time) (domain.Operation, error) {
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	unlock, err := e.lockGC()
	if err != nil {
		return domain.Operation{}, err
	}
	defer unlock()
	vm, err := e.loadAndDenyHostMutate(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	var plan gcPlan
	if !until.IsZero() {
		if vm.Version != expectedVersion || !domain.RetirementWindowOpen(until) {
			return domain.Operation{}, retirementDeny("emergency GC version or window changed")
		}
		if err := e.Policy.AssertRetiredGC(vm, until); err != nil {
			return domain.Operation{}, err
		}
		plan, err = e.assertGCPreflight(vm)
		if err != nil {
			return domain.Operation{}, err
		}
		if !domain.RetirementWindowOpen(until) {
			return domain.Operation{}, retirementDeny("emergency GC window closed during preflight")
		}
	}
	payload, err := powerIntentPayload(expectedVersion)
	if err != nil {
		return domain.Operation{}, err
	}
	op, reused, err := e.Store.CreateOperation(domain.OpGC, vmID, "gc", clientToken, payload, &expectedVersion)
	if err != nil {
		return op, err
	}
	if reused {
		// Succeeded → same op, no second undefine/erase. In-flight/failed → unknown_state
		// (caller polls). Deny-host / AssertCanGC already applied on the first attempt;
		// replay must not re-enter host mutate paths.
		return idempotentReplay(op, "gc")
	}
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "gc_erase", "", "", vmID)
	if err != nil {
		return op, err
	}
	if err := e.Policy.AssertRetiredGC(vm, until); err != nil {
		return e.failOp(op.OperationID, err)
	}
	// Full ownership/path/reference/NVRAM preflight BEFORE claim host/file effects.
	if until.IsZero() {
		plan, err = e.assertGCPreflight(vm)
		if err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	if vm.Version != expectedVersion {
		return e.failOp(op.OperationID, &policy.Error{Code: domain.CodeOCC, Message: "GC VM version changed before claim"})
	}
	if err := e.Store.ClaimVMOp(vmID, op.OperationID, expectedVersion); err != nil {
		return e.failOp(op.OperationID, err)
	}
	return e.executeClaimedGC(vm, op, plan, until)
}

func (e *Executor) executeClaimedGC(vm domain.VmRecord, op domain.Operation, plan gcPlan, until time.Time) (domain.Operation, error) {
	vmID := vm.VmID
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)

	if e.FaultHold != nil {
		e.FaultHold("before_gc_erase")
	}
	if vm.RetainDataRetirement {
		if err := e.verifyRetirementInventory(vm); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if !until.IsZero() && !domain.RetirementWindowOpen(until) {
		return e.ambiguousOutcome(op.OperationID, vmID, retirementDeny("emergency GC window closed before host dispatch"))
	}
	if e.Host != nil {
		if vm.LibvirtUUID == "" {
			return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{
				Code: domain.CodeOwnership, Message: "libvirt uuid required before GC undefine",
			})
		}
		var uerr error
		if plan.EraseNVRAM {
			if a, ok := e.Host.(*host.Adapter); ok {
				_, uerr = a.UndefineEraseNVRAM(vm.Name, vm.LibvirtUUID)
			} else {
				return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{
					Code:    domain.CodePolicyDeny,
					Message: "GC NVRAM erase requires Adapter host",
				})
			}
		} else {
			_, uerr = e.Host.Undefine(vm.Name, vm.LibvirtUUID)
		}
		if uerr != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, uerr)
		}
	}
	if err := e.eraseOSVolumeFiles(vm); err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if e.FaultHold != nil {
		e.FaultHold("after_host_effect")
	}
	if vm.RetainDataRetirement {
		if err := e.verifyRetirementGCOutcome(vm); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	vm.State = domain.VmDestroyed
	// Explicit OS allowlist only; DATA/base retained. Unknowns already denied above.
	vm.Volumes = policy.GCRetainVolumes(vm.Volumes)
	if e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	_, op, err := e.Store.CompleteClaimedOp(vm, vm.Version, op.OperationID)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	return op, nil
}

func (e *Executor) eraseOSVolumeFiles(vm domain.VmRecord) error {
	root := e.gcRoot()
	rootAbs := ""
	vmRoot := ""
	if root != "" {
		var err error
		rootAbs, err = filepath.Abs(root)
		if err != nil {
			return err
		}
		vmRoot, err = filepath.Abs(filepath.Join(rootAbs, vm.Name))
		if err != nil {
			return err
		}
	}
	for _, v := range policy.GCEraseVolumes(vm.Volumes) {
		if v.Path == "" {
			continue
		}
		if v.Kind == "data" || v.Kind == "base" {
			return &policy.Error{
				Code: domain.CodeInternal, Message: "refuse erase of retain kind",
				Details: map[string]any{"kind": v.Kind, "path": v.Path},
			}
		}
		path := v.Path
		if rootAbs != "" {
			abs, err := gcContainPath(rootAbs, vmRoot, v.Path, true)
			if err != nil {
				return err
			}
			path = abs
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "GC OS erase failed",
				Details: map[string]any{"path": path, "kind": v.Kind, "error": err.Error()},
			}
		}
	}
	return nil
}

func powerIntentPayload(expectedVersion int) (string, error) {
	b, err := json.Marshal(map[string]any{"expected_version": expectedVersion})
	return string(b), err
}

func (e *Executor) Start(vmID string, expectedVersion int, clientToken string) (domain.Operation, error) {
	return e.startWithPolicyHooks(vmID, expectedVersion, clientToken, nil)
}

func (e *Executor) startWithPolicyHooks(vmID string, expectedVersion int, clientToken string, hooks *powerRunHooks) (domain.Operation, error) {
	return e.startVM(vmID, expectedVersion, clientToken, hooks, false)
}

func (e *Executor) startVM(vmID string, expectedVersion int, clientToken string, hooks *powerRunHooks, resumePreparedSubnet bool) (domain.Operation, error) {
	if hooks != nil {
		if err := hooks.before(); err != nil {
			return domain.Operation{}, err
		}
	}
	vm, err := e.loadPowerVM(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	ctx := context.Background()
	subnet, unlock, err := e.lockProjectPower(ctx, vm, hooks)
	if err != nil {
		return domain.Operation{}, err
	}
	defer unlock()
	if err := e.verifySSDStart(vm); err != nil {
		return domain.Operation{}, err
	}
	payload, err := powerIntentPayload(expectedVersion)
	if err != nil {
		return domain.Operation{}, err
	}
	op, reused, err := e.Store.CreateOperation(domain.OpStart, vmID, "start", clientToken, payload, &expectedVersion)
	if err != nil {
		return op, err
	}
	if reused && (!resumePreparedSubnet || subnet == nil || op.Status != domain.OpPending || op.Stage != "start") {
		return idempotentReplay(op, "start")
	}
	if subnet != nil {
		if err := subnet.CheckProjectPower(ctx, vm, true); err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	if err := e.requireIPReservationBeforeStart(vm); err != nil {
		return e.failOp(op.OperationID, err)
	}
	pinnedVM := vm
	node, err := e.acquirePowerNode(vm)
	if err != nil {
		return e.failOp(op.OperationID, err)
	}
	defer node.release()
	if err := e.checkIPReservationPower(pinnedVM, "", node.HostUUID); err != nil {
		return e.failOp(op.OperationID, err)
	}
	if hooks != nil {
		if err := hooks.node(vm, node); err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	if err := e.Policy.AssertCanStartStop(vm); err != nil {
		return e.failOp(op.OperationID, err)
	}
	expectUUID := vm.LibvirtUUID
	if expectUUID == "" {
		return e.failOp(op.OperationID, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "libvirt uuid required before host mutate",
		})
	}
	if hooks != nil {
		if err := hooks.before(); err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{
		ExpectStatus: domain.OpPending,
		Status:       domain.OpRunning,
		Stage:        "host_start",
		VmID:         vmID,
	})
	if err != nil {
		return op, err
	}
	if err := e.Store.ClaimPowerVMOp(vm, op.OperationID, expectedVersion, node.HostUUID); err != nil {
		return e.failOp(op.OperationID, err)
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)

	if e.FaultHold != nil {
		e.FaultHold("before_host_start")
	}
	if hooks != nil {
		if err := hooks.claimed(op.OperationID); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if err := e.checkIPReservationPower(pinnedVM, op.OperationID, node.HostUUID); err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if err := e.verifySSDStart(vm); err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if _, err := node.Runtime.Start(vm.Name, expectUUID); err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{
		ExpectStatus: domain.OpRunning,
		ExpectStage:  "host_start",
		Status:       domain.OpRunning,
		Stage:        "host_confirm_running",
		VmID:         vmID,
	})
	if err != nil {
		// Host already invoked; BLOCKED/CAS loss is ambiguous — keep claim.
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if hooks != nil {
		if err := hooks.claimed(op.OperationID); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	snap, err := node.Runtime.WaitRunning(vm.Name, expectUUID)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if snap.UUID == "" || snap.UUID != expectUUID {
		return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "uuid missing or mismatch after host confirm",
			Details: map[string]any{"expect": expectUUID, "actual": snap.UUID},
		})
	}
	if snap.State != "running" {
		return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "host confirm did not reach running",
		})
	}
	if subnet != nil {
		if err := subnet.ConfigureProjectPort(ctx, vm, true); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
		if err := subnet.ObserveProjectPower(ctx, vm, true); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if e.FaultHold != nil {
		e.FaultHold("after_host_effect")
	}
	vm.State = domain.VmActive
	if e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	if hooks != nil {
		if err := hooks.claimed(op.OperationID); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if err := e.checkIPReservationPower(pinnedVM, op.OperationID, node.HostUUID); err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	_, op, err = e.Store.CompleteClaimedOp(vm, expectedVersion, op.OperationID)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	return op, nil
}

func (e *Executor) Stop(vmID string, expectedVersion int, clientToken string) (domain.Operation, error) {
	return e.stopWithPolicyHooks(vmID, expectedVersion, clientToken, nil)
}

func (e *Executor) stopWithPolicyHooks(vmID string, expectedVersion int, clientToken string, hooks *powerRunHooks) (domain.Operation, error) {
	if hooks != nil {
		if err := hooks.before(); err != nil {
			return domain.Operation{}, err
		}
	}
	vm, err := e.loadPowerVM(vmID)
	if err != nil {
		return domain.Operation{}, err
	}
	ctx := context.Background()
	subnet, unlock, err := e.lockProjectPower(ctx, vm, hooks)
	if err != nil {
		return domain.Operation{}, err
	}
	defer unlock()
	payload, err := powerIntentPayload(expectedVersion)
	if err != nil {
		return domain.Operation{}, err
	}
	op, reused, err := e.Store.CreateOperation(domain.OpStop, vmID, "stop", clientToken, payload, &expectedVersion)
	if err != nil {
		return op, err
	}
	if reused {
		return idempotentReplay(op, "stop")
	}
	if subnet != nil {
		if err := subnet.CheckProjectPower(ctx, vm, false); err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	pinnedVM := vm
	node, err := e.acquirePowerNode(vm)
	if err != nil {
		return e.failOp(op.OperationID, err)
	}
	defer node.release()
	if err := e.checkIPReservationPower(pinnedVM, "", node.HostUUID); err != nil {
		return e.failOp(op.OperationID, err)
	}
	if hooks != nil {
		if err := hooks.node(vm, node); err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	if err := e.Policy.AssertCanStartStop(vm); err != nil {
		return e.failOp(op.OperationID, err)
	}
	expectUUID := vm.LibvirtUUID
	if expectUUID == "" {
		return e.failOp(op.OperationID, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "libvirt uuid required before host mutate",
		})
	}
	if hooks != nil {
		if err := hooks.before(); err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{
		ExpectStatus: domain.OpPending,
		Status:       domain.OpRunning,
		Stage:        "host_stop",
		VmID:         vmID,
	})
	if err != nil {
		return op, err
	}
	if err := e.Store.ClaimPowerVMOp(vm, op.OperationID, expectedVersion, node.HostUUID); err != nil {
		return e.failOp(op.OperationID, err)
	}
	e.beginLive(op.OperationID)
	defer e.endLive(op.OperationID)

	if e.FaultHold != nil {
		e.FaultHold("before_host_stop")
	}
	if hooks != nil {
		if err := hooks.claimed(op.OperationID); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if err := e.checkIPReservationPower(pinnedVM, op.OperationID, node.HostUUID); err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if subnet != nil {
		if err := subnet.ConfigureProjectPort(ctx, vm, false); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if _, err := node.Runtime.Stop(vm.Name, expectUUID); err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{
		ExpectStatus: domain.OpRunning,
		ExpectStage:  "host_stop",
		Status:       domain.OpRunning,
		Stage:        "host_confirm_shutoff",
		VmID:         vmID,
	})
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if hooks != nil {
		if err := hooks.claimed(op.OperationID); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	snap, err := node.Runtime.WaitShutoff(vm.Name, expectUUID)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	if snap.UUID == "" || snap.UUID != expectUUID {
		return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "uuid missing or mismatch after host confirm",
			Details: map[string]any{"expect": expectUUID, "actual": snap.UUID},
		})
	}
	if snap.State != "shutoff" {
		return e.ambiguousOutcome(op.OperationID, vmID, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "host confirm did not reach shutoff",
		})
	}
	if subnet != nil {
		if err := subnet.ObserveProjectPower(ctx, vm, false); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if e.FaultHold != nil {
		e.FaultHold("after_host_effect")
	}
	vm.State = domain.VmStopped
	if e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	if hooks != nil {
		if err := hooks.claimed(op.OperationID); err != nil {
			return e.ambiguousOutcome(op.OperationID, vmID, err)
		}
	}
	if err := e.checkIPReservationPower(pinnedVM, op.OperationID, node.HostUUID); err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	_, op, err = e.Store.CompleteClaimedOp(vm, expectedVersion, op.OperationID)
	if err != nil {
		return e.ambiguousOutcome(op.OperationID, vmID, err)
	}
	return op, nil
}

// waitShutoffOrForce Destroy-falls-back only on typed ACPI timeout with verified
// UUID and live state. Observation/identity/unknown_state stay fail-closed.
// Does not mutate Adapter.WaitTimeout (shared Adapter is racy under concurrent ops).
func (e *Executor) waitShutoffOrForce(name, expectUUID string) (host.Snapshot, error) {
	snap, err := e.Host.WaitShutoff(name, expectUUID)
	if err == nil {
		return snap, nil
	}
	if !host.AllowsDestroyAfterWait(err, expectUUID, snap) {
		return snap, err
	}
	dsnap, derr := e.Host.Destroy(name, expectUUID)
	if derr != nil {
		return dsnap, joinWaitDestroy(err, derr)
	}
	snap2, err2 := e.Host.WaitShutoff(name, expectUUID)
	if err2 != nil {
		return snap2, joinWaitDestroy(err, err2)
	}
	return snap2, nil
}

func joinWaitDestroy(waitErr, destroyErr error) error {
	code := domain.CodeUnknownState
	msg := waitErr.Error()
	details := map[string]any{}
	if pe, ok := waitErr.(*policy.Error); ok {
		code = pe.Code
		msg = pe.Message
		for k, v := range pe.Details {
			details[k] = v
		}
	}
	details["destroy_error"] = destroyErr.Error()
	if pe, ok := destroyErr.(*policy.Error); ok {
		details["destroy_code"] = string(pe.Code)
		details["destroy_message"] = pe.Message
	}
	return &policy.Error{
		Code:    code,
		Message: msg + "; destroy: " + destroyErr.Error(),
		Details: details,
	}
}

// ambiguousOutcome: host may have mutated — durable BLOCKED + keep fence (no release).
func (e *Executor) ambiguousOutcome(id, vmID string, err error) (domain.Operation, error) {
	code := string(domain.CodeUnknownState)
	msg := err.Error()
	if pe, ok := err.(*policy.Error); ok {
		code = string(pe.Code)
		msg = pe.Message
	}
	op, berr := e.Store.BlockClaimedKeepFence(id, vmID, "ambiguous_host_outcome", code, msg)
	if berr != nil {
		// Fence must remain even if journal block write fails; surface both errors.
		return op, fmt.Errorf("block keep fence failed (%v); original: %w", berr, err)
	}
	return op, err
}

// idempotentReplay returns a prior client_token row without re-invoking host.
// Succeeded → same op; otherwise unknown_state so callers poll/wait (no second mutate).
func idempotentReplay(op domain.Operation, verb string) (domain.Operation, error) {
	if op.Status == domain.OpSucceeded {
		return op, nil
	}
	return op, &policy.Error{
		Code:    domain.CodeUnknownState,
		Message: "idempotent " + verb + " still in flight; retry later",
		Details: map[string]any{"operation_id": op.OperationID, "status": string(op.Status)},
	}
}

func (e *Executor) failOp(id string, err error) (domain.Operation, error) {
	code := string(domain.CodeInternal)
	msg := err.Error()
	if pe, ok := err.(*policy.Error); ok {
		code = string(pe.Code)
		msg = pe.Message
	}
	cur, gerr := e.Store.GetOperation(id)
	if gerr != nil {
		return cur, gerr
	}
	if cur.Status == domain.OpBlocked {
		// Do not demote BLOCKED to failed via ordinary fail path.
		return cur, err
	}
	stage := "failed"
	if e.Store.ProjectScoped() && cur.OpType == domain.OpCreate && cur.Stage == "storage_admit" && cur.VmID == "" {
		stage = "project_create_rejected_before_host"
	}
	op, uerr := e.Store.TransitionOperation(id, store.OpTransition{
		ExpectStatus: cur.Status,
		Status:       domain.OpFailed,
		Stage:        stage,
		ErrCode:      code,
		ErrMsg:       msg,
	})
	if uerr != nil {
		return op, uerr
	}
	return op, err
}

// ReleaseClaimProvenNoEffect is test/recovery helper for paths that never invoked host.
func (e *Executor) ReleaseClaimProvenNoEffect(vmID, opID string) error {
	return e.Store.ReleaseVMClaim(vmID, opID)
}

// DenyRemoveData is the explicit unprotect deny path (no break-glass).
func (e *Executor) DenyRemoveData(vmID string) (domain.Operation, error) {
	op, _, err := e.Store.CreateOperation(domain.OpQuarantine, vmID, "unprotect", "", "{}", nil)
	if err != nil {
		return op, err
	}
	vm, err := e.Store.GetVM(vmID)
	if err != nil {
		return e.failOp(op.OperationID, err)
	}
	if err := e.Policy.AssertCanRemoveDataFlag(vm); err != nil {
		return e.failOp(op.OperationID, err)
	}
	return e.failOp(op.OperationID, &policy.Error{
		Code:    domain.CodeInternal,
		Message: "break-glass must not exist",
	})
}

// ReplaceSpec is the G5 replace-generation request (synthetic or host-assisted).
type ReplaceSpec struct {
	VmID              string
	ExpectedVersion   int
	ImageDigest       string
	ConfigHash        string
	ClientToken       string
	SSHAuthorizedKeys []string
}

func replaceIntentPayload(spec ReplaceSpec) (string, error) {
	intent := map[string]any{
		"image_digest": spec.ImageDigest,
		"config_hash":  spec.ConfigHash,
	}
	if len(spec.SSHAuthorizedKeys) > 0 {
		intent["ssh_authorized_keys"] = spec.SSHAuthorizedKeys
		intent["seed_profile"] = "ansible-ed25519-v1"
	}
	b, err := json.Marshal(intent)
	return string(b), err
}

func applyNewGeneration(vm *domain.VmRecord, imageDigest, configHash, genID string) {
	for i := range vm.Generations {
		vm.Generations[i].Active = false
	}
	if genID == "" {
		genID = fmt.Sprintf("gen-%d", time.Now().UnixNano())
	}
	vm.Generations = append(vm.Generations, domain.Generation{
		GenerationID: genID, ImageDigest: imageDigest, ConfigHash: configHash, Active: true,
	})
	vm.ActiveGenerationID = genID
}

// ReplaceGeneration swaps active generation (journal-only when Host/Provisioner nil;
// with Host: stop→provisioner replace or marker→start). Live cutover still requires stand evidence.
func (e *Executor) ReplaceGeneration(spec ReplaceSpec) (domain.Operation, error) {
	if err := e.denyIfHostMutate(); err != nil {
		return domain.Operation{}, err
	}
	if len(spec.SSHAuthorizedKeys) > 0 {
		if err := provisioner.ValidateSSHKeys(spec.SSHAuthorizedKeys); err != nil {
			return domain.Operation{}, err
		}
		digest, err := provisioner.ImageDigest(spec.ImageDigest)
		if err != nil {
			return domain.Operation{}, err
		}
		spec.ImageDigest = digest
	}
	if spec.ImageDigest == "" || spec.ConfigHash == "" {
		return domain.Operation{}, &policy.Error{
			Code: domain.CodeUsage, Message: "image_digest and config_hash required",
		}
	}
	if err := e.denyIfDiskXMLMutate(); err != nil {
		return domain.Operation{}, err
	}
	vm, err := e.loadAndDenyHostMutate(spec.VmID)
	if err != nil {
		return domain.Operation{}, err
	}
	for _, volume := range vm.Volumes {
		if volume.Profile == provisioner.ColdDataProfile || volume.Profile == domain.SecondaryDataProfile {
			return domain.Operation{}, &policy.Error{Code: domain.CodePolicyDeny, Message: "OS generation replace is not qualified for the cold DATA volume profile"}
		}
	}
	payload, err := replaceIntentPayload(spec)
	if err != nil {
		return domain.Operation{}, err
	}
	ev := spec.ExpectedVersion
	op, reused, err := e.Store.CreateOperation(
		domain.OpReplaceGeneration, spec.VmID, "replace", spec.ClientToken, payload, &ev,
	)
	if err != nil {
		return op, err
	}
	if reused {
		if op.Status == domain.OpSucceeded {
			return op, nil
		}
		return op, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "idempotent replace-generation still in flight; retry later",
			Details: map[string]any{"operation_id": op.OperationID, "status": string(op.Status)},
		}
	}
	if err := e.Policy.AssertCanReplaceGeneration(vm); err != nil {
		return e.failOp(op.OperationID, err)
	}
	newGenID := fmt.Sprintf("gen-%d", time.Now().UnixNano())
	if e.Host != nil && e.Provisioner != nil {
		hw, herr := e.Provisioner.InspectReplaceHardware(vm.Name)
		if herr != nil {
			return e.failOp(op.OperationID, herr)
		}
		if hw.NetworkName != "" {
			vm.NetworkName = hw.NetworkName
			vm.MemoryMB = hw.MemoryMB
			vm.VCPUs = hw.VCPUs
		}
		if err := provisioner.RequireReplaceHardware(provisioner.Spec{
			NetworkName: vm.NetworkName, MemoryMB: vm.MemoryMB, VCPUs: vm.VCPUs,
		}); err != nil {
			return e.failOp(op.OperationID, err)
		}
		diskGB := vm.DiskGB
		if diskGB <= 0 {
			diskGB = 10
		}
		// Native source/key admission must finish before claiming/Stop. Legacy
		// synthetic provisioners retain their journal replay contract.
		if admission, ok := e.Provisioner.(interface {
			AdmitReplaceSeed(provisioner.Spec) error
		}); ok {
			if err := admission.AdmitReplaceSeed(provisioner.Spec{
				Name: vm.Name, IP: vm.IP, MAC: vm.Mac, ImageDigest: spec.ImageDigest,
				ConfigHash: spec.ConfigHash, GenerationID: newGenID, ExpectUUID: vm.LibvirtUUID,
				PreviousGenerationID: vm.ActiveGenerationID, DiskGB: diskGB, MemoryMB: vm.MemoryMB,
				VCPUs: vm.VCPUs, NetworkName: vm.NetworkName, Gateway: vm.Gateway,
				SSHAuthorizedKeys: spec.SSHAuthorizedKeys,
			}); err != nil {
				return e.failOp(op.OperationID, err)
			}
		} else if err := e.Provisioner.AssertOverlaySize(spec.ImageDigest, diskGB); err != nil {
			return e.failOp(op.OperationID, err)
		}
	}
	op, err = e.Store.UpdateOperation(op.OperationID, domain.OpRunning, "cutover", "", "", spec.VmID)
	if err != nil {
		return op, err
	}
	if err := e.Store.ClaimVMOp(spec.VmID, op.OperationID, spec.ExpectedVersion); err != nil {
		return e.failOp(op.OperationID, err)
	}

	if e.Host != nil {
		expectUUID := vm.LibvirtUUID
		if expectUUID == "" {
			return e.failOp(op.OperationID, &policy.Error{
				Code: domain.CodeOwnership, Message: "libvirt uuid required before host mutate",
			})
		}
		e.beginLive(op.OperationID)
		defer e.endLive(op.OperationID)

		op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{
			ExpectStatus: domain.OpRunning, ExpectStage: "cutover",
			Status: domain.OpRunning, Stage: "host_stop", VmID: spec.VmID,
		})
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, err)
		}
		if _, err := e.Host.Stop(vm.Name, expectUUID); err != nil {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, err)
		}
		if _, err := e.waitShutoffOrForce(vm.Name, expectUUID); err != nil {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, err)
		}
		op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{
			ExpectStatus: domain.OpRunning, ExpectStage: "host_stop",
			Status: domain.OpRunning, Stage: "host_provision_replace", VmID: spec.VmID,
		})
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, err)
		}
		if e.Provisioner != nil {
			if vm.IP == "" || vm.Mac == "" {
				return e.ambiguousOutcome(op.OperationID, spec.VmID, &policy.Error{
					Code: domain.CodeUsage, Message: "ip and mac required on VM for host replace_generation",
				})
			}
			if vm.ActiveGenerationID == "" {
				return e.ambiguousOutcome(op.OperationID, spec.VmID, &policy.Error{
					Code: domain.CodeUnknownState, Message: "active_generation_id required for replace_generation",
				})
			}
			diskGB := vm.DiskGB
			if diskGB <= 0 {
				diskGB = 10
			}
			if e.FaultHold != nil {
				e.FaultHold("before_host_provision")
			}
			res, perr := e.Provisioner.ReplaceGeneration(provisioner.Spec{
				Name: vm.Name, IP: vm.IP, MAC: vm.Mac,
				GuestHostname: e.Store.GuestHostname(vm.Name),
				ImageDigest:   spec.ImageDigest, ConfigHash: spec.ConfigHash,
				GenerationID: newGenID, ExpectUUID: expectUUID,
				PreviousGenerationID: vm.ActiveGenerationID,
				DiskGB:               diskGB,
				MemoryMB:             vm.MemoryMB,
				VCPUs:                vm.VCPUs,
				NetworkName:          vm.NetworkName,
				Gateway:              vm.Gateway,
				DNSServers:           append([]string(nil), vm.DNSServers...),
				SSHAuthorizedKeys:    append([]string(nil), spec.SSHAuthorizedKeys...),
			})
			if perr != nil {
				return e.ambiguousOutcome(op.OperationID, spec.VmID, perr)
			}
			if disk, _ := res.Details["disk"].(string); disk != "" {
				vm.Volumes = append(vm.Volumes, domain.Volume{
					VolumeID: newGenID + "-os", Path: disk, Kind: "generation", OwnerVmID: vm.VmID,
				})
			}
			if seed, _ := res.Details["seed"].(string); seed != "" {
				vm.Volumes = append(vm.Volumes, domain.Volume{
					VolumeID: newGenID + "-seed", Path: seed, Kind: "seed", OwnerVmID: vm.VmID,
				})
			}
			if e.FaultHold != nil {
				e.FaultHold("after_host_effect")
			}
		}
		op, err = e.Store.TransitionOperation(op.OperationID, store.OpTransition{
			ExpectStatus: domain.OpRunning, ExpectStage: "host_provision_replace",
			Status: domain.OpRunning, Stage: "host_start", VmID: spec.VmID,
		})
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, err)
		}
		if e.FaultHold != nil {
			e.FaultHold("before_host_start")
		}
		if _, err := e.Host.Start(vm.Name, expectUUID); err != nil {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, err)
		}
		snap, err := e.Host.WaitRunning(vm.Name, expectUUID)
		if err != nil {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, err)
		}
		if snap.UUID == "" || snap.UUID != expectUUID {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, &policy.Error{
				Code: domain.CodeOwnership, Message: "uuid missing or mismatch after host confirm",
				Details: map[string]any{"expect": expectUUID, "actual": snap.UUID},
			})
		}
		vm.State = domain.VmActive
		if snap.UUID != "" {
			vm.LibvirtUUID = snap.UUID
		}
		applyNewGeneration(&vm, spec.ImageDigest, spec.ConfigHash, newGenID)
	} else {
		applyNewGeneration(&vm, spec.ImageDigest, spec.ConfigHash, "")
	}
	if e.FaultHold != nil {
		e.FaultHold("before_db_commit")
	}
	_, op, err = e.Store.CompleteClaimedOp(vm, spec.ExpectedVersion, op.OperationID)
	if err != nil {
		if e.Host != nil {
			return e.ambiguousOutcome(op.OperationID, spec.VmID, err)
		}
		return op, err
	}
	return op, nil
}
