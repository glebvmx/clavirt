package libvirtbackend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

const ColdMigrationWorkerArg = "--cold-migration-worker"
const migrationWorkerLimit = 4 << 20

type ColdMigrationWorkerConfig struct {
	Executable      string
	MetadataTimeout time.Duration
	TransferTimeout time.Duration
}

func (c ColdMigrationWorkerConfig) Validate() error {
	if !filepath.IsAbs(c.Executable) || filepath.Clean(c.Executable) != c.Executable || c.MetadataTimeout <= 0 || c.TransferTimeout <= 0 || c.MetadataTimeout > 24*time.Hour || c.TransferTimeout > 24*time.Hour {
		return fmt.Errorf("invalid migration worker executable/time limits")
	}
	return nil
}

type coldWorkerRequest struct {
	LiveBinding              *store.LiveMigrationBinding         `json:"live_binding,omitempty"`
	LiveDispatch             *store.LiveMigrationDispatch        `json:"live_dispatch,omitempty"`
	LiveProfile              *LivePrecopyProfile                 `json:"live_profile,omitempty"`
	ImportedBackup           *ImportedBackupSource               `json:"imported_backup,omitempty"`
	CopyProfile              *CopyProfile                        `json:"copy_profile,omitempty"`
	RecoveryRetained         *recoveryRetainedRequest            `json:"recovery_retained,omitempty"`
	PolicySource             *LocalBackupSource                  `json:"policy_source,omitempty"`
	PolicyImported           *ImportedBackupSource               `json:"policy_imported,omitempty"`
	PolicyVerification       *policyVerificationRequest          `json:"policy_verification,omitempty"`
	LocalBackup              *LocalBackupSource                  `json:"local_backup,omitempty"`
	LocalRestore             *LocalBackupSource                  `json:"local_restore,omitempty"`
	RecoveryResolution       *recoveryResolutionRequest          `json:"recovery_resolution,omitempty"`
	RecoveryDefinitionIntent *store.RecoveryDefinitionIntent     `json:"recovery_definition_intent,omitempty"`
	Recovery                 *recoveryNativeRequest              `json:"recovery,omitempty"`
	Version                  int                                 `json:"version"`
	Method                   string                              `json:"method"`
	Destination              executor.ColdMigrateDestination     `json:"destination"`
	VM                       domain.VmRecord                     `json:"vm,omitempty"`
	VmID                     string                              `json:"vm_id,omitempty"`
	Namespace                string                              `json:"namespace,omitempty"`
	File                     executor.ColdMigrateTransferredFile `json:"file"`
	UUID                     string                              `json:"uuid,omitempty"`
	Name                     string                              `json:"name,omitempty"`
	XML                      string                              `json:"xml,omitempty"`
	Networks                 []executor.ColdMigrateNetworkFact   `json:"networks,omitempty"`
	MetadataSHA256           string                              `json:"metadata_sha256,omitempty"`
	RestoreTarget            *store.RestoreTargetReceipt         `json:"restore_target,omitempty"`
	RestoreIntent            *store.RestoreDefinitionIntent      `json:"restore_intent,omitempty"`
	RestoreMode              string                              `json:"restore_mode,omitempty"`
}
type coldWorkerResponse struct {
	LiveSourceJob          *bool                                      `json:"live_source_job,omitempty"`
	LiveOutcome            *store.LiveMigrationOutcomeProof           `json:"live_outcome,omitempty"`
	LivePreparation        *executor.LiveMigrationPreparation         `json:"live_preparation,omitempty"`
	CopyInventory          *importvm.Preview                          `json:"copy_inventory,omitempty"`
	RecoveryRetainedIntent *store.RecoveryRetainedTargetIntent        `json:"recovery_retained_intent,omitempty"`
	RecoveryRetainedResult *store.RecoveryRetainedTargetResult        `json:"recovery_retained_result,omitempty"`
	PolicySource           *policySourceObservation                   `json:"policy_source,omitempty"`
	PolicyPublication      *store.BackupPolicyPublicationProof        `json:"policy_publication,omitempty"`
	RecoveryResolution     *store.RecoveryResolutionProof             `json:"recovery_resolution,omitempty"`
	RecoveryAbsence        *store.RecoveryAbsenceProof                `json:"recovery_absence,omitempty"`
	RecoveryDefinition     *store.RecoveryDefinitionReceipt           `json:"recovery_definition,omitempty"`
	Version                int                                        `json:"version"`
	OK                     bool                                       `json:"ok"`
	Identity               executor.ColdMigrateNodeIdentity           `json:"identity"`
	Observation            executor.ColdMigrateDefinitionObservation  `json:"observation"`
	Destination            executor.ColdMigrateDestinationObservation `json:"destination"`
	BackupSource           *executor.BackupSourceObservation          `json:"backup_source,omitempty"`
	UUID                   string                                     `json:"uuid,omitempty"`
	RestoreDefinition      *store.RestoreDefinitionReceipt            `json:"restore_definition,omitempty"`
	RestoreResolution      *store.RestoreResolutionProof              `json:"restore_resolution,omitempty"`
}
type coldWorkerNode struct {
	config  ColdMigrationWorkerConfig
	dest    executor.ColdMigrateDestination
	command func(context.Context) *exec.Cmd
}

func (c ColdMigrationWorkerConfig) CopyFactory(d executor.ColdMigrateDestination) (executor.ColdMigrateCopyNode, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &coldWorkerNode{config: c, dest: d}, nil
}
func (c ColdMigrationWorkerConfig) DefinitionFactory(d executor.ColdMigrateDestination) (executor.ColdMigrateDefinitionNode, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &coldWorkerNode{config: c, dest: d}, nil
}
func (c ColdMigrationWorkerConfig) ObserveDestination(d executor.ColdMigrateDestination, vm domain.VmRecord, networks []executor.ColdMigrateNetworkFact, domainXML string) (executor.ColdMigrateDestinationObservation, error) {
	n := coldWorkerNode{config: c, dest: d}
	r, err := n.call(context.Background(), coldWorkerRequest{Method: "destination", VM: vm, Networks: networks, XML: domainXML}, nil, false)
	return r.Destination, err
}

// ObserveBackupSource uses the pinned owner node through the bounded metadata
// worker. It does not read VM bytes or claim that the source is copy-ready.
func (c ColdMigrationWorkerConfig) ObserveBackupSource(d executor.ColdMigrateDestination, vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	if err := c.Validate(); err != nil {
		return executor.BackupSourceObservation{}, err
	}
	if err := backupSourceBinding(d, vm); err != nil {
		return executor.BackupSourceObservation{}, err
	}
	n := coldWorkerNode{config: c, dest: d}
	r, err := n.call(context.Background(), coldWorkerRequest{Method: "backup-source", VM: vm}, nil, false)
	if err != nil {
		return executor.BackupSourceObservation{}, err
	}
	return validateBackupSourceResponse(d, vm, r.BackupSource)
}

func validateBackupSourceResponse(d executor.ColdMigrateDestination, vm domain.VmRecord, observation *executor.BackupSourceObservation) (executor.BackupSourceObservation, error) {
	if observation == nil || observation.NodeID != vm.NodeID || observation.HostUUID != d.HostUUID || observation.VMID != vm.VmID || observation.UUID != vm.LibvirtUUID || observation.Version != vm.Version || observation.Name != vm.LibvirtName || !observation.DataProtected || len(observation.Files) == 0 || len(observation.MetadataSHA256) != 64 || observation.State != "shutoff" || !observation.Persistent || observation.Autostart || observation.AutostartOnce || observation.CopyReady {
		return executor.BackupSourceObservation{}, fmt.Errorf("backup source worker observation misbound")
	}
	source := *observation
	want := source.MetadataSHA256
	source.MetadataSHA256 = ""
	raw, marshalErr := json.Marshal(source)
	sum := sha256.Sum256(raw)
	if marshalErr != nil || hex.EncodeToString(sum[:]) != want {
		return executor.BackupSourceObservation{}, fmt.Errorf("backup source metadata digest mismatch")
	}
	return *observation, nil
}

// ObserveBackupAbort needs persistent identity/power flags, not a valid image,
// source volume metadata or accessible archive. Same pinned bounded worker.
func (c ColdMigrationWorkerConfig) ObserveBackupAbort(ctx context.Context, d executor.ColdMigrateDestination, b store.BackupBinding) (store.BackupAbortProof, error) {
	if err := b.Validate(); err != nil {
		return store.BackupAbortProof{}, err
	}
	if b.HostUUID != d.HostUUID {
		return store.BackupAbortProof{}, fmt.Errorf("backup abort pinned source host changed")
	}
	if err := backupSourceBinding(d, b.SourceVM); err != nil {
		return store.BackupAbortProof{}, err
	}
	n := coldWorkerNode{config: c, dest: d}
	r, err := n.call(ctx, coldWorkerRequest{Method: "backup-abort-observe", VM: b.SourceVM}, nil, false)
	if err != nil {
		return store.BackupAbortProof{}, err
	}
	return executor.ColdBackupAbortObservation(b, r.Identity, r.Observation)
}

func (n *coldWorkerNode) CheckRuntime(text string) error {
	_, err := n.call(context.Background(), coldWorkerRequest{Method: "runtime-check", XML: text}, nil, false)
	return err
}
func (n *coldWorkerNode) CheckNetworks(facts []executor.ColdMigrateNetworkFact) error {
	_, err := n.call(context.Background(), coldWorkerRequest{Method: "network-check", Networks: facts}, nil, false)
	return err
}
func (n *coldWorkerNode) Identity() (executor.ColdMigrateNodeIdentity, error) {
	r, err := n.call(context.Background(), coldWorkerRequest{Method: "probe"}, nil, false)
	return r.Identity, err
}
func (n *coldWorkerNode) Close() error { return nil } // every RPC child owns/closes its native connection
func (n *coldWorkerNode) VerifyFile(name string, size int64, digest string) error {
	_, err := n.call(context.Background(), coldWorkerRequest{Method: "verify", Name: name, File: executor.ColdMigrateTransferredFile{Size: size, SHA256: digest}}, nil, true)
	return err
}
func (n *coldWorkerNode) Observe(uuid, name string) (executor.ColdMigrateDefinitionObservation, error) {
	r, err := n.call(context.Background(), coldWorkerRequest{Method: "observe", UUID: uuid, Name: name}, nil, false)
	return r.Observation, err
}
func (n *coldWorkerNode) DefineOnly(xml string) (string, error) {
	r, err := n.call(context.Background(), coldWorkerRequest{Method: "define", XML: xml}, nil, false)
	return r.UUID, err
}
func (n *coldWorkerNode) UploadFresh(ctx context.Context, vm, namespace string, f executor.ColdMigrateTransferredFile, source io.Reader) error {
	_, err := n.call(ctx, coldWorkerRequest{Method: "upload", VmID: vm, Namespace: namespace, File: f}, source, true)
	return err
}

type migrationWorkerOutput struct{ bytes.Buffer }

func (w *migrationWorkerOutput) Write(p []byte) (int, error) {
	if len(p) > migrationWorkerLimit-w.Len() {
		return 0, fmt.Errorf("migration worker output limit")
	}
	return w.Buffer.Write(p)
}

// No native call or journal callback survives a successful return. Timeout kills
// and waits for the RPC process; remote accepted effects remain UNKNOWN and are
// reconciled by the fenced operation, never promoted from a process exit alone.
func (n *coldWorkerNode) call(parent context.Context, r coldWorkerRequest, source io.Reader, transfer bool) (out coldWorkerResponse, err error) {
	if err = n.config.Validate(); err != nil {
		return out, err
	}
	timeout := n.config.MetadataTimeout
	if transfer {
		timeout = n.config.TransferTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	r.Version, r.Destination = 1, n.dest
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > migrationWorkerLimit {
		return out, fmt.Errorf("invalid migration worker request")
	}
	rd, wr, err := os.Pipe()
	if err != nil {
		return out, err
	}
	defer rd.Close()
	defer wr.Close()
	cmd := exec.CommandContext(ctx, n.config.Executable, ColdMigrationWorkerArg)
	if n.command != nil {
		cmd = n.command(ctx)
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.ExtraFiles = append([]*os.File{rd}, cmd.ExtraFiles...)
	cmd.Stdin = source
	var stdout migrationWorkerOutput
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if n.command == nil {
		cmd.Env = coldWorkerEnvironment(r)
	}
	if err = cmd.Start(); err != nil {
		return out, fmt.Errorf("migration worker could not start")
	}
	_ = rd.Close()
	requestDone := make(chan error, 1)
	go func() { _, err := wr.Write(raw); _ = wr.Close(); requestDone <- err }()
	err = cmd.Wait()
	_ = wr.Close()
	requestErr := <-requestDone
	if err != nil || requestErr != nil || ctx.Err() != nil {
		return out, fmt.Errorf("migration worker failed or timed out; remote outcome unknown")
	}
	d := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	d.DisallowUnknownFields()
	if err = d.Decode(&out); err != nil {
		return out, fmt.Errorf("migration worker response invalid")
	}
	var trailing any
	if err = d.Decode(&trailing); err != io.EOF || out.Version != 1 || !out.OK {
		return out, fmt.Errorf("migration worker response incomplete")
	}
	return out, nil
}

// Local peer/restore probes run trusted qemu-img from a fixed system PATH.
// Never inherit the daemon's credentials or caller-controlled PATH.
func coldWorkerEnvironment(r coldWorkerRequest) []string {
	env := []string{"LANG=C", "LC_ALL=C", "G6_LIBVIRT_LIVE=1"}
	if r.LiveProfile != nil || r.CopyProfile != nil || r.Recovery != nil || r.RecoveryResolution != nil || r.RecoveryRetained != nil || r.LocalBackup != nil || r.LocalRestore != nil || r.ImportedBackup != nil {
		env = append(env, "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
	}
	return env
}

// ServeColdMigrationWorker reads a single bounded request from the inherited FD,
// and raw upload bytes from stdin. It owns no database, power or storage-delete
// API; owned registration recovery has an explicit separately scoped method.
func ServeColdMigrationWorker(request io.Reader, data io.Reader, output io.Writer) error {
	return serveColdMigrationWorker(request, data, output, OpenColdMigrateDefinitionNode, OpenColdMigrateCopyNode, ObserveColdMigrateDestination)
}
func serveColdMigrationWorker(request io.Reader, data io.Reader, output io.Writer, definition executor.ColdMigrateDefinitionFactory, copy executor.ColdMigrateCopyFactory, dest executor.ColdMigrateDestinationObserver) error {
	raw, err := io.ReadAll(io.LimitReader(request, migrationWorkerLimit+1))
	if err != nil || len(raw) > migrationWorkerLimit {
		return fmt.Errorf("invalid worker input")
	}
	var r coldWorkerRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&r); err != nil || r.Version != 1 {
		return fmt.Errorf("invalid worker request")
	}
	var trailing any
	if err = d.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("trailing worker input")
	}
	if strings.HasPrefix(r.Method, "live-precopy-") || r.LiveProfile != nil || r.LiveBinding != nil || r.LiveDispatch != nil {
		return serveLivePrecopyPreparation(r, output)
	}
	if r.Method == "backup-imported-abort-observe" {
		return serveImportedBackupAbort(r, output, observeImportedBackupAbort)
	}
	if r.PolicyImported != nil || r.Method == "policy-imported-source-observe" {
		return serveImportedPolicyWorker(r, output, observeImportedPolicySource)
	}
	if r.ImportedBackup != nil || strings.HasPrefix(r.Method, "backup-imported-") {
		return serveImportedBackupWorker(r, output, openImportedBackupReader)
	}
	if strings.HasPrefix(r.Method, "copy-") {
		return serveCopyWorker(r, output, runNativeCopy)
	}
	if r.CopyProfile != nil {
		return fmt.Errorf("copy cannot enter another worker scope")
	}
	if r.Method == "recovery-retained-observe" || r.Method == "recovery-retained-unregister" {
		return serveRecoveryRetainedWorker(r, output, openRecoveryRetainedTarget)
	}
	if r.RecoveryRetained != nil {
		return fmt.Errorf("mixed retained registration and another worker scope")
	}
	if r.Method == "policy-source-observe" || r.Method == "policy-publication-verify" {
		return servePolicyOutcomeWorker(r, output, observeLocalPolicySource)
	}
	if r.PolicySource != nil || r.PolicyVerification != nil {
		return fmt.Errorf("mixed policy and other worker scope")
	}
	if strings.HasPrefix(r.Method, "restore-local-") {
		return serveLocalRestoreWorker(r, data, output, openLocalRestoreNode)
	}
	if r.LocalRestore != nil {
		return fmt.Errorf("local restore cannot enter another worker scope")
	}
	if r.Method == "backup-local-abort-observe" {
		return serveLocalBackupAbortWorker(r, output, observeLocalBackupAbort)
	}
	if strings.HasPrefix(r.Method, "backup-local-") {
		return serveLocalBackupWorker(r, output, openLocalBackupReader)
	}
	if r.LocalBackup != nil {
		return fmt.Errorf("local backup cannot enter another worker scope")
	}
	if r.Method == "recovery-local-resolve" {
		return serveRecoveryResolutionWorker(r, output, openRecoveryLocalResolver)
	}
	if r.Method == "recovery-local-absence" || r.Method == "recovery-local-define" {
		return serveRecoveryDefinitionWorker(r, output, openRecoveryLocalTransfer)
	}
	if strings.HasPrefix(r.Method, "recovery-local-") {
		return serveRecoveryTransferWorker(r, data, output, openRecoveryLocalTransfer)
	}
	if r.Recovery != nil || r.RecoveryResolution != nil || r.RecoveryDefinitionIntent != nil {
		return fmt.Errorf("mixed recovery and legacy worker scope")
	}
	if err = r.Destination.Validate(); err != nil {
		return fmt.Errorf("invalid worker destination")
	}
	out := coldWorkerResponse{Version: 1, OK: true}
	switch r.Method {
	case "restore-resolve":
		node, err := definition(r.Destination)
		if err != nil {
			return err
		}
		defer node.Close()
		resolver, ok := node.(restoreResolutionNode)
		if !ok {
			return fmt.Errorf("restore resolution capability unavailable")
		}
		proof, err := resolveRestoreDomain(resolver, r.Destination, r.VM, r.RestoreMode, r.RestoreTarget, r.RestoreIntent)
		if err != nil {
			return err
		}
		out.RestoreResolution = &proof
	case "restore-define":
		if r.RestoreTarget == nil || r.RestoreIntent == nil {
			return fmt.Errorf("restore definition request missing")
		}
		node, err := definition(r.Destination)
		if err != nil {
			return err
		}
		defer node.Close()
		capable, ok := node.(restoreDefinitionNode)
		if !ok {
			return fmt.Errorf("restore definition capability unavailable")
		}
		proof, err := defineRestoreDomain(capable, r.Destination, r.VM, *r.RestoreTarget, *r.RestoreIntent, r.Networks)
		if err != nil {
			return err
		}
		out.RestoreDefinition = &proof
	case "backup-download":
		if err = backupSourceBinding(r.Destination, r.VM); err != nil {
			return err
		}
		node, err := definition(r.Destination)
		if err != nil {
			return err
		}
		defer node.Close()
		reader, ok := node.(interface {
			DownloadBackupSource(domain.VmRecord, string, int64, string, io.Writer) error
		})
		if !ok {
			return fmt.Errorf("raw backup source capability unavailable")
		}
		return reader.DownloadBackupSource(r.VM, r.Name, r.File.Size, r.MetadataSHA256, output) // stdout is raw, no JSON suffix
	case "upload":
		node, err := copy(r.Destination)
		if err != nil {
			return err
		}
		defer node.Close()
		if err = node.UploadFresh(context.Background(), r.VmID, r.Namespace, r.File, data); err != nil {
			return err
		}
	case "destination":
		out.Destination, err = dest(r.Destination, r.VM, r.Networks, r.XML)
		if err != nil {
			return err
		}
	case "probe", "verify", "observe", "define", "network-check", "runtime-check", "capacity-check", "backup-source", "backup-abort-observe":
		if r.Method == "backup-source" || r.Method == "backup-abort-observe" {
			if err = backupSourceBinding(r.Destination, r.VM); err != nil {
				return err
			}
		}
		if r.Method == "backup-abort-observe" {
			if err = (store.BackupBinding{Schema: 1, HostUUID: r.Destination.HostUUID, SourceVM: r.VM}).Validate(); err != nil {
				return err
			}
		}
		node, err := definition(r.Destination)
		if err != nil {
			return err
		}
		defer node.Close()
		switch r.Method {
		case "backup-abort-observe":
			out.Identity, err = node.Identity()
			if err != nil {
				return err
			}
			before, observeErr := node.Observe(r.VM.LibvirtUUID, r.VM.LibvirtName)
			if observeErr != nil {
				return observeErr
			}
			out.Observation, err = node.Observe(r.VM.LibvirtUUID, r.VM.LibvirtName)
			if err != nil {
				return err
			}
			if before != out.Observation {
				return fmt.Errorf("backup abort source identity changed during observation")
			}
			_, err = executor.ColdBackupAbortObservation(store.BackupBinding{Schema: 1, HostUUID: r.Destination.HostUUID, SourceVM: r.VM}, out.Identity, out.Observation)
		case "backup-source":
			observer, ok := node.(interface {
				ObserveBackupSource(domain.VmRecord) (executor.BackupSourceObservation, error)
			})
			if !ok {
				return fmt.Errorf("backup source observation unavailable")
			}
			var source executor.BackupSourceObservation
			source, err = observer.ObserveBackupSource(r.VM)
			out.BackupSource = &source
		case "capacity-check":
			checker, ok := node.(interface{ CheckCapacity(int64) error })
			if !ok {
				return fmt.Errorf("capacity capability unavailable")
			}
			err = checker.CheckCapacity(r.File.Size)
		case "runtime-check":
			err = node.CheckRuntime(r.XML)
		case "network-check":
			err = node.CheckNetworks(r.Networks)
		case "probe":
			out.Identity, err = node.Identity()
		case "verify":
			err = node.VerifyFile(r.Name, r.File.Size, r.File.SHA256)
		case "observe":
			out.Observation, err = node.Observe(r.UUID, r.Name)
		case "define":
			out.UUID, err = node.DefineOnly(r.XML)
		}
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported worker capability")
	}
	encoded, err := json.Marshal(out)
	if err != nil || len(encoded) > migrationWorkerLimit {
		return fmt.Errorf("invalid worker result")
	}
	_, err = output.Write(encoded)
	return err
}
