//go:build libvirt

// The Developer Alpha daemon accepts a local simulated project only.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/httpserver"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/metrics"
	"github.com/glebvmx/clavirt/internal/observability"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/qual"
	"github.com/glebvmx/clavirt/internal/securitygroup"
	"github.com/glebvmx/clavirt/internal/store"
	libvirtbackend "github.com/glebvmx/clavirt/libvirt-backend"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func projectTLSProfileCategories(profile *httpserver.ProjectTLSProfile) map[string][]string {
	categories := map[string][]string{}
	if profile == nil {
		return categories
	}
	if len(profile.KeyExchangeGroups) != 0 {
		categories["key_exchange_groups"] = profile.KeyExchangeGroups
	}
	if len(profile.SuiteHashes) != 0 {
		categories["suite_hashes"] = profile.SuiteHashes
	}
	if len(profile.LocalSignatureSchemes) != 0 {
		categories["local_signature_schemes"] = profile.LocalSignatureSchemes
	}
	if len(profile.CertificateSignatureAlgorithms) != 0 {
		categories["certificate_signature_algorithms"] = profile.CertificateSignatureAlgorithms
	}
	if profile.ApplyGitLabOAuth {
		categories["gitlab_oauth_scope"] = []string{"enabled"}
	}
	return categories
}

func run(argv []string) int {
	prog := programName(os.Args[0], "clavirtd", "kvmd-libvirt")
	// Register before configuration and reconciliation so shutdown cannot take
	// the default SIGUSR1 action while an opt-in owner is still starting.
	hostShutdownSignals := make(chan os.Signal, 1)
	signal.Notify(hostShutdownSignals, syscall.SIGUSR1)
	defer signal.Stop(hostShutdownSignals)
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	bind := fs.String("bind", "127.0.0.1:8787", "listen address (loopback unless auth=on)")
	dbPath := fs.String("db", "", "sqlite path (required)")
	lockPath := fs.String("owner-lock", "/run/kvm-platform/kvmd.owner.lock", "exclusive lifetime owner lock")
	nodeID := fs.String("node-id", "", "stable local node identity; required for import preview")
	liveProfilePath := fs.String("live-migrate-stage-profile", "", "private bounded native pre-copy stage profile; no default/production profile")
	liveGrant := fs.String("allow-live-migrate-uuid", "", "separate exact UUID grant for selected native live migration/cancel/outcome; no power grant")
	migrationNodes := fs.String("migration-nodes", "", "two-node JSON config: pinned TLS migration and owner-bound power")
	migrationMetadataTimeout := fs.Duration("migration-metadata-timeout", 30*time.Second, "deadline for each isolated migration metadata/define RPC")
	migrationTransferTimeout := fs.Duration("migration-transfer-timeout", 30*time.Minute, "deadline for each isolated migration upload/raw verification RPC")
	uri := fs.String("libvirt-uri", "qemu:///system", "libvirt URI")
	ssdRoot := provisioner.RegisterStorageRootFlags(fs)
	overlayRoot := fs.String("overlay-root", "", "lab: VM generation/data root (ENOSPC loop); empty=storage-root")
	projectFile := fs.String("project-profile", "", "opt-in private project/RBAC/quota profile; no staff UI or host maintenance routes")
	projectVPCFile := fs.String("project-vpc-profile", "", "opt-in private local project VPC profile")
	tlsCertFile := fs.String("tls-cert-file", "", "explicit project TLS certificate (owner-only)")
	tlsKeyFile := fs.String("tls-key-file", "", "explicit project TLS private key (owner-only)")
	tlsProfileFile := fs.String("project-tls-crypto-profile", "", "owner-only experimental Project API TLS suite profile")
	projectAPIBind := fs.String("project-api-bind", "", "additional private TLS API endpoint for a loopback project listener")
	projectAPIInterface := fs.String("project-api-interface", "", "bind the additional project API to an owned VPC bridge or an exact private /32 on lo")
	projectAPICert := fs.String("project-api-cert-file", "", "certificate for the additional project API endpoint")
	projectAPIKey := fs.String("project-api-key-file", "", "owner-only key for the additional project API endpoint")
	authMode := fs.String("auth", "", "on|off|auto")
	tokenFile := fs.String("token-file", "", "bearer token file")
	metricsTokenFile := fs.String("metrics-token-file", "", "optional scrape-only bearer for GET /metrics (owner-only file; never equals API token)")
	// Lab-only: advance policy clock for GC boundary without mutating retention constant.
	clockOffset := fs.Float64("policy-clock-offset-s", 0, "add seconds to policy clock (GC boundary lab; 0=wall clock)")
	budgetGB := fs.Float64("storage-budget-gb", -1, "bounded disposable create budget in GB (-1=unlimited; 0=deny all)")
	denyHostMutate := fs.Bool("deny-host-mutate", false, "refuse create/replace/quarantine/restore/gc; start/stop only with --allow-host-mutate-uuid")
	sgProfilePath := fs.String("security-group-profile", "", "private exact SG/IPAM profile; schema2 explicitly grants native port IDs; no power grant")
	sgColdPath := fs.String("security-group-link-cold-profile", "", "private original acknowledged-connect cold-containment grant; disables ordinary link dispatch")
	sgEnvironment := fs.String("security-group-environment", "", "stage|prod; must match private SG profile")
	adoptionProfilePath := fs.String("adoption-profile", "", "private local host/node and exact UUID/name grants for import and power only")
	copyProfilePath := fs.String("prepare-copy-profile", "", "private pinned offline-copy profile; no boot or source mutation")
	bootPolicyPath := fs.String("boot-policy-profile", "", "private pinned regular-autostart-only profile")
	bootPolicyGrant := fs.String("allow-boot-policy-uuid", "", "grant only configured autostart change; no power or one-shot mutation")
	copyNetworkPath := fs.String("copy-network-profile", "", "private stopped prepared-copy NIC profile; no host network creation")
	copyNetworkGrant := fs.String("allow-copy-network-uuid", "", "grant only configured stopped-copy NIC change; no power or guest writes")
	guestNetworkPath := fs.String("guest-network-profile", "", "private fixed netplan DHCP profile; no power/link/key/cache writes")
	guestNetworkGrant := fs.String("allow-guest-network-uuid", "", "grant only configured isolated/down copy netplan file operation")
	guestProfilePath := fs.String("guest-key-maintenance-profile", "", "private configured isolated guest key/cache cleanup profile")
	guestGrant := fs.String("allow-guest-key-maintenance-uuid", "", "grant only configured guest key maintenance; no power or networking")
	seedProfilePath := fs.String("seed-key-rotation-profile", "", "private pinned stopped-copy ISO public-key rotation profile")
	seedGrant := fs.String("allow-seed-key-rotation-uuid", "", "grant only configured stopped-copy seed key rotation; no power")
	copyGrant := fs.String("allow-prepare-copy-uuid", "", "with deny-host-mutate, grant preview/prepare-off for one NEW UUID only")
	allowUUID := fs.String("allow-host-mutate-uuid", "", "with --deny-host-mutate, allow start/stop for this physical UUID; also admits enroll (prefer --allow-enroll-uuid for journal-only)")
	allowEnrollUUID := fs.String("allow-enroll-uuid", "", "with --deny-host-mutate, allow EnrollExisting only for this UUID (does not enable start/stop)")
	allowMigrateUUID := fs.String("allow-cold-migrate-uuid", "", "with --deny-host-mutate and --migration-nodes, grant migration and retained-source rollback for this physical UUID only")
	allowBackupUUID := fs.String("allow-cold-backup-uuid", "", "with deny-host-mutate, migration-nodes and backup-root, allow cold archive capture for this physical UUID only")
	backupRoot := fs.String("backup-root", "", "existing private archive root on observed local host; no default or automatic creation")
	backupLocalSource := fs.String("backup-local-source-config", "", "server-only local current-owner host/pool/root JSON; local archive is not independent DR")
	backupImportedSource := fs.String("backup-imported-source-config", "", "opt-in local adopted BIOS file graph/root UID+identity JSON; no pool, restore or automatic publication")
	policyRuntimePath := fs.String("backup-policy-config", "", "private immutable one-slot, finite or recurring admission/run config; default disabled")
	policyRuntimeUUID := fs.String("allow-backup-policy-uuid", "", "explicit policy UUID; still requires independent power/backup grants")
	policyBootUUID := fs.String("allow-policy-boot-uuid", "", "exact schema3 managed-boot policy UUID; no standalone boot API")
	policyRecoveryUUID := fs.String("allow-backup-policy-recovery-uuid", "", "exact managed policy UUID for original source availability restoration; no new capture")
	allowRestoreUUID := fs.String("allow-cold-restore-uuid", "", "with deny-host-mutate and pinned migration-nodes, grant explicit cold restore phases for this physical UUID")
	restoreArchive := fs.String("restore-archive-root", "", "server-only private archive root on observed local host")
	restoreLocalSource := fs.String("restore-local-source-config", "", "explicit same-owner local restore host/pool/root JSON; no cross-host promotion")
	restoreArchiveDirectory := fs.String("restore-archive-directory", "", "explicit received archive directory for local restore; historical receipt paths unchanged")
	restoreWork := fs.String("restore-work-dir", "", "server-only previously verified work-copy directory")
	recoveryHandoff := fs.String("recovery-handoff-config", "", "owner-only prepared platform-fenced source or target profile; not unplanned failover")
	recoveryTarget := fs.String("recovery-target-config", "", "server-only independent target node/host/pool/root/archive-copy JSON; grants no lifecycle by itself")
	restoreStaging := fs.String("restore-staging-root", "", "server-only private staging parent; no automatic root creation")
	labFake := fs.Bool("lab-fake-host", false, "lab: Fake host + seed; no libvirt Open; isolated dest")
	seedUUID := fs.String("lab-seed-uuid", "", "lab: seed Fake domain UUID")
	seedName := fs.String("lab-seed-name", "", "lab: seed Fake domain name")
	seedState := fs.String("lab-seed-state", "shutoff", "lab: seed Fake domain state")
	faultHoldStage := fs.String("fault-hold-stage", "", "lab: park forever at stage (before_host_provision|after_host_effect|before_db_commit|...)")
	faultHoldMarker := fs.String("fault-hold-marker", "", "lab: write marker path when fault-hold engages")
	dropCreateReply := fs.String("lab-drop-create-reply-once", "", "lab: drop first successful create HTTP reply after effect")
	obsConfig := fs.String("obs-config", "", "opt-in O01 observability JSON (empty ⇒ DefaultService: no_data, empty SLO/SLA)")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	if !*labFake || !*denyHostMutate || *projectFile == "" || *authMode != "on" ||
		!strings.HasPrefix(*bind, "127.0.0.1:") || *projectAPIBind != "" {
		fmt.Fprintln(os.Stderr, "Developer Alpha requires an authenticated loopback project with --lab-fake-host --deny-host-mutate")
		return 2
	}
	emergencyRetirement, emergencyErr := loadEmergencyRetirement()
	if emergencyErr != nil {
		fmt.Fprintln(os.Stderr, emergencyErr)
		return 2
	}
	if emergencyRetirement != nil && (*projectFile == "" || *labFake || *denyHostMutate ||
		*uri != "qemu:///system" || *authMode != "on" || *clockOffset != 0) {
		fmt.Fprintln(os.Stderr, "emergency GC requires a native mutable authenticated project owner")
		return 2
	}
	if *projectFile != "" {
		if err := httpserver.ValidateProjectFlagNames(fs); err != nil {
			fmt.Fprintln(os.Stderr, "project boot:", err)
			return 2
		}
	}
	if err := provisioner.ValidateStorageRootFlags(fs); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
		return 2
	}
	liveProfile, liveErr := loadLiveMigration(*liveProfilePath, *liveGrant, *nodeID, *denyHostMutate, !*labFake && *uri == "qemu:///system", *authMode == "on" && *tokenFile != "")
	if liveErr != nil {
		fmt.Fprintln(os.Stderr, "live migration profile:", liveErr)
		return 2
	}
	var migrationConfig *executor.ColdMigrateNodeConfig
	if *migrationNodes != "" {
		c, err := executor.LoadColdMigrateNodeConfig(*migrationNodes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: migration nodes: %v\n", prog, err)
			return 2
		}
		if *labFake || *uri != "qemu:///system" || *nodeID != c.Source.ID {
			fmt.Fprintf(os.Stderr, "%s: migration requires local qemu:///system and matching --node-id\n", prog)
			return 2
		}
		migrationConfig = &c
	}
	migrateParsed, err := parseColdMigrateGrant(*allowMigrateUUID, *denyHostMutate, migrationConfig != nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
		return 2
	}
	localBackupConfig, err := loadLocalBackupSource(*backupLocalSource, *nodeID, *allowBackupUUID, *backupRoot, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: local backup configuration: %v\n", prog, err)
		return 2
	}
	importedBackupConfig, err := loadImportedBackupSource(*backupImportedSource, *nodeID, *allowBackupUUID, *backupRoot, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if err != nil {
		fmt.Fprintln(os.Stderr, "imported backup configuration:", err)
		return 2
	}
	if importedBackupConfig != nil && (localBackupConfig != nil || migrationConfig != nil || *authMode != "on" || *tokenFile == "") {
		fmt.Fprintln(os.Stderr, "imported backup requires authenticated standalone local source scope")
		return 2
	}
	backupParsed, err := parseColdBackupGrant(*allowBackupUUID, *backupRoot, *denyHostMutate, migrationConfig != nil || localBackupConfig != nil || importedBackupConfig != nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
		return 2
	}
	policyFile, err := loadBackupPolicyRuntimeFile(*policyRuntimePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy profile: %v\n", err)
		return 2
	}
	var policyConfig *executor.BackupPolicyRuntimeConfig
	var policySchedule *executor.BackupPolicyScheduleConfig
	var policyPublisher executor.BackupPolicyPublisher
	if policyFile != nil || *policyRuntimeUUID != "" {
		if *labFake || *uri != "qemu:///system" || (localBackupConfig == nil && importedBackupConfig == nil) || *authMode != "on" || *tokenFile == "" {
			fmt.Fprintln(os.Stderr, "policy requires authenticated native local backup runtime")
			return 2
		}
		executable, err := os.Executable()
		if err != nil {
			return 1
		}
		worker := libvirtbackend.ColdMigrationWorkerConfig{Executable: executable, MetadataTimeout: *migrationMetadataTimeout, TransferTimeout: *migrationTransferTimeout}
		if importedBackupConfig != nil {
			if *bootPolicyPath != "" || *bootPolicyGrant != "" {
				fmt.Fprintln(os.Stderr, "managed policy and standalone boot API are exclusive")
				return 2
			}
			policyConfig, policySchedule, policyPublisher, err = prepareImportedBackupPolicyProfile(policyFile, *policyRuntimeUUID, *policyBootUUID, importedBackupConfig, *dbPath, *backupRoot, *denyHostMutate, worker)
		} else {
			if *policyBootUUID != "" {
				fmt.Fprintln(os.Stderr, "policy boot grant requires imported schema3 profile")
				return 2
			}
			policyConfig, policySchedule, policyPublisher, err = prepareBackupPolicyProfile(policyFile, *policyRuntimeUUID, localBackupConfig, *dbPath, *backupRoot, *denyHostMutate, worker)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "policy runtime: %v\n", err)
			return 2
		}
	}

	if *policyBootUUID != "" && policyConfig == nil && policySchedule == nil {
		fmt.Fprintln(os.Stderr, "policy boot grant requires configured policy")
		return 2
	}
	if *policyRecoveryUUID != "" && (*policyRecoveryUUID != *policyBootUUID || importedBackupConfig == nil || (policyConfig == nil && policySchedule == nil)) {
		fmt.Fprintln(os.Stderr, "policy recovery requires exact imported boot scope")
		return 2
	}
	var policyBootFactory func(libvirtbackend.BootPolicyProfile) (executor.ConfiguredBootPolicy, error)

	handoffConfig, err := loadRecoveryHandoff(*recoveryHandoff, *allowRestoreUUID, *nodeID, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if err != nil {
		fmt.Fprintln(os.Stderr, "recovery handoff profile:", err)
		return 2
	}
	if handoffConfig != nil && (migrationConfig != nil || *restoreLocalSource != "" || *recoveryTarget != "" || *restoreArchiveDirectory != "") {
		fmt.Fprintln(os.Stderr, "handoff is a distinct recovery profile; mixed remote/local restore configuration refused")
		return 2
	}
	localRestoreConfig, err := loadLocalBackupSource(*restoreLocalSource, *nodeID, *allowRestoreUUID, *restoreArchive, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: local restore configuration: %v\n", prog, err)
		return 2
	}
	if (*restoreArchiveDirectory != "" && localRestoreConfig == nil) || (localRestoreConfig != nil && *recoveryTarget != "") {
		fmt.Fprintln(os.Stderr, "copied archive requires local restore; local restore and cross-host recovery are distinct profiles")
		return 2
	}
	if handoffConfig != nil && *restoreArchive != handoffConfig.Target.ArchiveDirectory {
		fmt.Fprintln(os.Stderr, "handoff archive root must exactly select the configured independent copy")
		return 2
	}
	restoreParsed, err := parseColdRestoreGrant(*allowRestoreUUID, *restoreArchive, *restoreWork, *restoreStaging, *denyHostMutate, migrationConfig != nil || localRestoreConfig != nil || handoffConfig != nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
		return 2
	}
	if localRestoreConfig != nil {
		worker := libvirtbackend.ColdMigrationWorkerConfig{Executable: "/preflight-only", MetadataTimeout: *migrationMetadataTimeout, TransferTimeout: *migrationTransferTimeout}
		if _, err = libvirtbackend.NewLocalColdRestoreRuntimeArtifacts(*localRestoreConfig, localRestoreConfig.ColdMigrateNodeIdentity, *restoreArchive, *restoreArchiveDirectory, *restoreWork, *restoreStaging, worker); err != nil {
			fmt.Fprintln(os.Stderr, "local restore profile:", err)
			return 2
		}
	}
	recoveryConfig, err := loadColdRecoveryTarget(*recoveryTarget, restoreParsed, migrationConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: recovery configuration: %v\n", prog, err)
		return 2
	}
	if *dbPath == "" {
		fmt.Fprintf(os.Stderr, "%s: --db required\n", prog)
		return 2
	}
	sgCold, coldErr := loadSGLinkColdProfile(*sgColdPath)
	if coldErr != nil {
		fmt.Fprintln(os.Stderr, "cold SG profile:", coldErr)
		return 2
	}
	sgProfile, sgErr := loadSecurityGroups(*sgProfilePath, *sgEnvironment, *nodeID, *dbPath, *denyHostMutate, !*labFake && *uri == "qemu:///system", sgCold)
	if sgErr != nil || (sgProfile != nil && (*authMode != "on" || *tokenFile == "")) {
		fmt.Fprintln(os.Stderr, "SG requires authenticated private local deny-mode profile:", sgErr)
		return 2
	}
	adoptionProfile, adoptionErr := loadAdoption(*adoptionProfilePath, *nodeID, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if adoptionErr != nil || (adoptionProfile != nil && (*allowUUID != "" || *allowEnrollUUID != "" || *authMode != "on" || *tokenFile == "")) {
		fmt.Fprintln(os.Stderr, "adoption requires authenticated local profile and no overlapping power/enroll flags")
		return 2
	}
	copyProfile, copyErr := loadCopyProfile(*copyProfilePath, *copyGrant, *nodeID, *ssdRoot, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	bootPolicyProfile, bootPolicyErr := loadBootPolicy(*bootPolicyPath, *bootPolicyGrant, *nodeID, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if bootPolicyErr != nil || bootPolicyProfile != nil && (*authMode != "on" || *tokenFile == "") {
		fmt.Fprintln(os.Stderr, "boot policy requires authenticated local pinned profile and exact grant")
		return 2
	}
	copyNetworkProfile, copyNetworkErr := loadCopyNetwork(*copyNetworkPath, *copyNetworkGrant, *nodeID, *ssdRoot, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if copyNetworkErr != nil || copyNetworkProfile != nil && (*authMode != "on" || *tokenFile == "") {
		fmt.Fprintln(os.Stderr, "copy network requires authenticated local pinned profile and exact grant")
		return 2
	}
	guestNetworkProfile, guestNetworkErr := loadGuestNetwork(*guestNetworkPath, *guestNetworkGrant, *nodeID, *ssdRoot, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if guestNetworkErr != nil || guestNetworkProfile != nil && (*authMode != "on" || *tokenFile == "") {
		fmt.Fprintln(os.Stderr, "guest network requires authenticated local private profile and exact grant")
		return 2
	}
	guestProfile, guestErr := loadGuestMaintenance(*guestProfilePath, *guestGrant, *nodeID, *ssdRoot, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if guestErr != nil || guestProfile != nil && (*authMode != "on" || *tokenFile == "") {
		fmt.Fprintln(os.Stderr, "guest maintenance requires authenticated local profile and exact grant")
		return 2
	}
	seedProfile, seedErr := loadSeedRotation(*seedProfilePath, *seedGrant, *nodeID, *ssdRoot, *denyHostMutate, !*labFake && *uri == "qemu:///system")
	if seedErr != nil {
		fmt.Fprintln(os.Stderr, "seed profile:", seedErr)
		return 2
	}
	if copyErr != nil {
		fmt.Fprintln(os.Stderr, "copy profile:", copyErr)
		return 2
	}
	if !*labFake && os.Getenv("G6_LIBVIRT_LIVE") != "1" {
		fmt.Fprintf(os.Stderr, "%s: G6_LIBVIRT_LIVE=1 required (no silent Fake)\n", prog)
		return 2
	}
	hostPart, _, err := net.SplitHostPort(*bind)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: bad --bind: %v\n", prog, err)
		return 2
	}
	localPKI := false
	if *projectFile != "" {
		originalProfile := *tlsProfileFile
		if err := resolveLocalPKI(*ssdRoot, hostPart, *projectAPIBind, tlsCertFile, tlsKeyFile, tlsProfileFile, projectAPICert, projectAPIKey); err != nil {
			fmt.Fprintln(os.Stderr, "local project PKI:", err)
			return 2
		}
		localPKI = originalProfile == "" && *tlsProfileFile != ""
	}
	auth, project, transportTLS, err := httpserver.ResolveScopedAuthTLS(hostPart, *authMode, *tokenFile, *projectFile, *ssdRoot, *dbPath, *tlsCertFile, *tlsKeyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: auth: %v\n", prog, err)
		return 2
	}
	if err := httpserver.ValidateProjectFlags(fs, project); err != nil {
		fmt.Fprintln(os.Stderr, "project boot:", err)
		return 2
	}
	var projectAPITLS *tls.Config
	if *projectAPIBind != "" || *projectAPICert != "" || *projectAPIKey != "" || *projectAPIInterface != "" {
		host, port, splitErr := net.SplitHostPort(*projectAPIBind)
		portNumber, parseErr := strconv.ParseUint(port, 10, 16)
		ip := net.ParseIP(host)
		if project == nil || transportTLS == nil || !net.ParseIP(hostPart).IsLoopback() ||
			splitErr != nil || parseErr != nil || portNumber == 0 || ip.To4() == nil || !ip.IsPrivate() {
			fmt.Fprintln(os.Stderr, "additional project API requires loopback TLS and a fixed private IPv4 endpoint")
			return 2
		}
		projectAPITLS, err = httpserver.LoadProjectTLS(host, *projectAPICert, *projectAPIKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, "additional project API:", err)
			return 2
		}
	}

	if mt := strings.TrimSpace(*metricsTokenFile); mt != "" {
		if err := auth.AttachMetricsTokenFile(mt); err != nil {
			fmt.Fprintf(os.Stderr, "%s: metrics token: %v\n", prog, err)
			return 2
		}
	}
	if *denyHostMutate && hostPart != "127.0.0.1" && hostPart != "::1" && hostPart != "localhost" {
		fmt.Fprintf(os.Stderr, "%s: --deny-host-mutate requires loopback --bind\n", prog)
		return 2
	}
	var allowParsed string
	if *allowUUID != "" {
		parsed, perr := executor.ParseAllowHostMutateUUID(*allowUUID)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "%s: --allow-host-mutate-uuid must be a UUID\n", prog)
			return 2
		}
		if !*denyHostMutate {
			fmt.Fprintf(os.Stderr, "%s: --allow-host-mutate-uuid requires --deny-host-mutate (no global unlock)\n", prog)
			return 2
		}
		allowParsed = parsed
	}
	var enrollParsed string
	if *allowEnrollUUID != "" {
		parsed, perr := executor.ParseAllowHostMutateUUID(*allowEnrollUUID)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "%s: --allow-enroll-uuid must be a UUID\n", prog)
			return 2
		}
		if !*denyHostMutate {
			fmt.Fprintf(os.Stderr, "%s: --allow-enroll-uuid requires --deny-host-mutate\n", prog)
			return 2
		}
		enrollParsed = parsed
	}

	vpcProfile, vpcErr := loadProjectVPC(*projectVPCFile, project, *nodeID, !*labFake && *uri == "qemu:///system", *authMode == "on" && !*denyHostMutate)
	if vpcErr != nil || vpcProfile != nil && sgProfile != nil {
		fmt.Fprintln(os.Stderr, "project VPC requires one local shared kernel authority:", vpcErr)
		return 2
	}
	var shutdownProfile *projectHostShutdownProfile
	if vpcProfile != nil {
		shutdownProfile = vpcProfile.HostShutdown
	}
	if project != nil && len(project.HostShutdown) != 0 {
		if vpcProfile != nil || *labFake || *denyHostMutate || *uri != "qemu:///system" || *authMode != "on" {
			fmt.Fprintln(os.Stderr, "legacy host shutdown requires the authenticated local project owner")
			return 2
		}
		shutdownProfile, err = loadLegacyHostShutdown(project.HostShutdown)
		if err != nil {
			fmt.Fprintln(os.Stderr, "legacy host shutdown profile:", err)
			return 2
		}
	}
	if shutdownProfile == nil {
		signal.Stop(hostShutdownSignals)
	}
	if project != nil && (project.Attachments != nil || len(project.VMAttachments) > 0) && vpcProfile == nil {
		fmt.Fprintln(os.Stderr, "project attachments require the native VPC profile")
		return 2
	}

	if project != nil && (project.BridgePort != nil || len(project.VMBridgePorts) > 0) && (sgProfile != nil || vpcProfile != nil && project.Attachments == nil && !project.BridgePort.IsSet() || *labFake ||
		*denyHostMutate || *uri != "qemu:///system" || *authMode != "on") {
		fmt.Fprintln(os.Stderr, "project bridge port requires the native owner and original VPC attachments")
		return 2
	}

	lock, err := qual.AcquireExclusive(*lockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: owner lock: %v\n", prog, err)
		return 1
	}
	defer func() { _ = lock.Unlock() }()

	var st *store.Store
	if project == nil {
		st, err = store.Open(*dbPath)
	} else {
		st, err = store.OpenProject(*dbPath, project.Policy)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: store: %v\n", prog, err)
		return 1
	}
	defer st.Close()

	var operatorUI *httpserver.OperatorUI
	loadOperatorUI := func() error {
		var uiErr error
		operatorUI, uiErr = httpserver.LoadOperatorUIForListener(project, *bind, transportTLS != nil)
		if uiErr != nil {
			return uiErr
		}
		if operatorUI != nil && !auth.Required {
			return fmt.Errorf("operator UI requires API authentication")
		}
		return nil
	}
	tlsProfile, err := httpserver.LoadProjectTLSProfile(*tlsProfileFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "project TLS profile:", err)
		return 2
	}
	if tlsProfile != nil {
		if project == nil || transportTLS == nil {
			fmt.Fprintln(os.Stderr, "project TLS profile requires an authenticated project TLS listener")
			return 2
		}
		if err := loadOperatorUI(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		incompatible, err := httpserver.CheckProjectTLSServerProfile(transportTLS, tlsProfile, hostPart)
		if err != nil {
			fmt.Fprintln(os.Stderr, "project TLS profile:", err)
			return 2
		}
		if incompatible {
			log.Printf("project TLS profile audit: local Go client or listener violated the TLS profile")
		}
		listeners := map[string]*tls.Config{*bind: transportTLS}
		if projectAPITLS != nil {
			listeners[*projectAPIBind] = projectAPITLS
			host, _, _ := net.SplitHostPort(*projectAPIBind)
			incompatible, err := httpserver.CheckProjectTLSServerProfile(projectAPITLS, tlsProfile, host)
			if err != nil {
				fmt.Fprintln(os.Stderr, "additional project API TLS profile:", err)
				return 2
			}
			if incompatible {
				log.Printf("additional project API TLS profile audit: local Go client or listener violated the TLS profile")
			}
		}
		for _, consumer := range operatorUI.CheckProjectTLSConsumers(listeners, tlsProfile) {
			log.Printf("project TLS consumer %s: %s", consumer.Consumer, consumer.Status)
			if consumer.Local && consumer.Status != "compatible" && tlsProfile.Mode == "enforce" {
				fmt.Fprintln(os.Stderr, "project TLS profile compatibility with configured UI client not established")
				return 2
			}
		}
		log.Printf("project TLS consumers terraform, clavirtctl, Python operations and external project owners: unknown")
		if tlsProfile.ApplyGitLabOAuth {
			log.Printf("project TLS consumer GitLab OAuth endpoint compatibility: unknown")
		}
		tlsAudit := httpserver.NewProjectTLSAuditLimiter(st.AuditProjectTLSViolation, st.AuditProjectTLSCertificateViolation)
		if err := httpserver.ApplyProjectTLSProfile(transportTLS, tlsProfile, tlsAudit.Record, tlsAudit.RecordCertificate); err != nil {
			fmt.Fprintln(os.Stderr, "project TLS profile:", err)
			return 2
		}
		if err := checkProjectHTTPSServer(&http.Server{TLSConfig: transportTLS}); err != nil {
			fmt.Fprintln(os.Stderr, "project TLS profile:", err)
			return 2
		}
		if projectAPITLS != nil {
			if err := httpserver.ApplyProjectTLSProfile(projectAPITLS, tlsProfile, tlsAudit.Record, tlsAudit.RecordCertificate); err != nil {
				fmt.Fprintln(os.Stderr, "additional project API TLS profile:", err)
				return 2
			}
			if err := checkProjectHTTPSServer(&http.Server{TLSConfig: projectAPITLS}); err != nil {
				fmt.Fprintln(os.Stderr, "additional project API TLS profile:", err)
				return 2
			}
		}
		if err := operatorUI.ApplyProjectTLSProfile(listeners, tlsProfile, tlsAudit.Record, tlsAudit.RecordCertificate); err != nil {
			fmt.Fprintln(os.Stderr, "operator project TLS profile:", err)
			return 2
		}
	}
	var profileVersion uint64
	var profileDigest, profileMode string
	var profileSuites []string
	profileCategories := projectTLSProfileCategories(tlsProfile)
	if tlsProfile != nil {
		profileVersion, profileDigest, profileMode, profileSuites = tlsProfile.Version, tlsProfile.Digest, tlsProfile.Mode, tlsProfile.CipherSuites
	}
	if err := st.CheckProjectTLSProfile(profileVersion, profileDigest, profileMode, profileSuites, profileCategories); err != nil {
		fmt.Fprintln(os.Stderr, "project TLS profile state:", err)
		return 2
	}

	offset := *clockOffset
	pol := policy.New(func() float64 {
		return float64(time.Now().UnixNano())/1e9 + offset
	})
	var ex *executor.Executor
	var projectSerial httpserver.ConsoleBackend
	var restoreProjectSubnets func(context.Context) error
	var operatorInterfaces func(domain.VmRecord) ([]httpserver.VMInterface, error)
	var operatorDomains func(context.Context) ([]host.LookupResult, error)
	if *labFake {
		if project != nil {
			if project.Policy.HostUUID != "lab-fake" {
				fmt.Fprintln(os.Stderr, "project fake host identity mismatch")
				return 2
			}
			project.HostCheck = func() error { return nil }
			project.CreateCheck = func(string, int) error { return nil }
			project.NetworkCheck = func() error { return nil }
		}

		fake := host.NewFake()
		if *seedUUID != "" {
			parsed, perr := executor.ParseAllowHostMutateUUID(*seedUUID)
			if perr != nil {
				fmt.Fprintf(os.Stderr, "%s: --lab-seed-uuid must be a UUID\n", prog)
				return 2
			}
			name := *seedName
			if name == "" {
				name = "demo-guest"
			}
			stt := *seedState
			if stt != "running" {
				stt = "shutoff"
			}
			fake.Domains[name] = host.Snapshot{Name: name, State: stt, UUID: parsed}
		}
		ex = executor.New(st, pol, fake)
		ex.GCRoot = *ssdRoot
		if *denyHostMutate {
			ex.DenyHostMutate = true
			if allowParsed != "" {
				ex.AllowHostMutateUUID = map[string]struct{}{allowParsed: {}}
			}
			if enrollParsed != "" {
				ex.AllowEnrollUUID = map[string]struct{}{enrollParsed: {}}
			}
		}
		log.Printf("%s lab-fake-host=true deny=%v allow=%s enroll=%s", prog, *denyHostMutate, allowParsed, enrollParsed)
	} else {
		// Always open libvirt for RO Inspect (/metrics host gauges). deny-host-mutate
		// without allow-* used to skip Open → Host=nil → permanent HostCollectionUnknown.
		// Mutations stay refused via DenyHostMutate; provisioner/cold-migrate only when
		// not in the pure deny-host gate (or when allow-UUID enroll/mutate is set).
		backend, err := libvirtbackend.Open(*uri)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: libvirt: %v\n", prog, err)
			return 1
		}
		defer backend.Close()
		operatorInterfaces = backend.OperatorInterfaces
		operatorDomains = backend.OperatorDomains

		if project != nil {
			projectSerial = libvirtbackend.ProjectSerial{Root: *ssdRoot}
			if project.Policy.HostUUID == "lab-fake" {
				fmt.Fprintln(os.Stderr, "project native/fake identity mismatch")
				return 2
			}
			project.HostCheck = func() error {
				actual, err := backend.HostUUID()
				if err != nil || actual != project.Policy.HostUUID {
					return fmt.Errorf("project physical host authority changed")
				}
				return nil
			}
			project.NetworkCheck = func() error {
				return project.CheckNetwork(backend.ProjectNetworkXML, backend.ImportPeerXML, project.Policy.HostUUID)
			}
			project.CreateCheck = func(image string, disk int) error {
				inspector := &provisioner.LibvirtDisposable{SSDRoot: *ssdRoot, Ops: backend}
				return inspector.AssertOverlaySize(image, disk)
			}
			// Missing network/catalog closes admission, while original journal readback
			// remains available. Checks run fresh before each effect, never activate.
		}

		// Live guests need more than the unit-test 5s default for ACPI shutoff.
		adapter := host.NewAdapter(backend)
		adapter.WaitTimeout = 120 * time.Second
		ex = executor.New(st, pol, adapter)
		if project != nil && !*denyHostMutate {
			guestDNS, err := backend.NewGuestDNSBackend(project.Policy.HostUUID)
			if err != nil {
				fmt.Fprintln(os.Stderr, "project guest DNS:", err)
				return 2
			}
			ex.GuestDNS = guestDNS
		}
		ex.LockNativeGC = func() (func(), error) {
			return fssecure.LockOwnerOnlyFile("/run/clavirt-retirement-gc.lock")
		}
		ex.GCRoot = *ssdRoot
		if project != nil && project.BackupPort != nil && !*denyHostMutate {
			ex.BackupPort = &executor.BackupPortRuntime{
				VMID: project.BackupPort.VMID, UUID: project.BackupPort.UUID, Name: project.BackupPortVMName(),
				Access: backend.BackupFilePort,
			}
		}
		var bridgeBootSubnetPeerCheck func(name, uuid, network, bridge, mac string) error
		if project != nil && (project.BridgePort != nil || len(project.VMBridgePorts) > 0) {
			readPort := func(port *httpserver.ProjectBridgePort) (string, error) {
				vm, err := st.GetVM(port.VMID)
				if err != nil || vm.LibvirtUUID != port.UUID || (port.IsSet() && (vm.SubnetID == "" || !vm.DataProtected)) || vm.Name != port.VMName || (vm.LibvirtName != "" && vm.LibvirtName != port.VMName) {
					return "", fmt.Errorf("bridge port project journal binding differs")
				}
				if base := project.VMAttachments[port.VMName]; base != nil {
					if err := base.CheckJournalVM(vm); err != nil {
						return "", err
					}
				}
				return vm.BridgePortHash, nil
			}
			makeRuntime := func(port *httpserver.ProjectBridgePort) *executor.BridgePortRuntime {
				checkPort := func(vm domain.VmRecord, recover bool) (string, error) {
					if _, err := readPort(port); err != nil {
						return "", err
					}
					if err := project.HostCheck(); err != nil {
						return "", err
					}
					if err := port.Attachment().CheckNetworks(backend.ProjectNetworkXML); err != nil {
						return "", err
					}
					kind := "network"
					if recover && vm.SubnetID != "" && bridgeBootSubnetPeerCheck != nil {
						if vm.NetworkName == project.Policy.Network {
							return "", fmt.Errorf("managed subnet recovery cannot use the legacy network")
						}
						kind = "network-inactive"
					}
					primary, err := backend.ProjectNetworkXML(kind, vm.NetworkName)
					if err != nil {
						return "", err
					}
					if err := port.CheckPrimary(vm, primary); err != nil {
						return "", err
					}
					if err := backend.BridgePortDomain(vm, nil, port.Attachment()); err != nil {
						return "", err
					}
					peers, err := backend.ImportPeerXML()
					if err != nil {
						return "", err
					}
					for _, hash := range []string{"", port.Hash()} {
						p := *project
						checkedSubnet := false
						if recover && vm.SubnetID != "" && bridgeBootSubnetPeerCheck != nil {
							p.SubnetPeerCheck = func(name, uuid, network, bridge, mac string) error {
								if err := bridgeBootSubnetPeerCheck(name, uuid, network, bridge, mac); err != nil {
									return err
								}
								if name == vm.Name && uuid == vm.LibvirtUUID && network == vm.NetworkName && mac == vm.Mac {
									checkedSubnet = true
								}
								return nil
							}
						}
						// Override only this VM while comparing pre/post topology.
						if port == project.BridgePort {
							p.BridgePortState = func() (string, error) { return hash, nil }
						} else {
							p.VMBridgePortState = func(other *httpserver.ProjectBridgePort) (string, error) {
								if other == port {
									return hash, nil
								}
								return readPort(other)
							}
						}
						if p.CheckNetwork(backend.ProjectNetworkXML, func() ([]string, error) { return peers, nil }, project.Policy.HostUUID) == nil &&
							(!recover || vm.SubnetID == "" || bridgeBootSubnetPeerCheck == nil || checkedSubnet) {
							return hash, nil
						}
					}
					return "", fmt.Errorf("native bridge port neither matches the original nor the target topology")
				}
				return &executor.BridgePortRuntime{
					VMID: port.VMID, UUID: port.UUID, Hash: port.Hash(),
					Observe:         func(vm domain.VmRecord) (string, error) { return checkPort(vm, false) },
					ObserveRecovery: func(vm domain.VmRecord) (string, error) { return checkPort(vm, true) },
					Apply: func(vm domain.VmRecord, present bool) error {
						return backend.BridgePortDomain(vm, &present, port.Attachment())
					},
				}
			}
			if project.BridgePort != nil {
				project.BridgePortState = func() (string, error) { return readPort(project.BridgePort) }
				ex.BridgePort = makeRuntime(project.BridgePort)
			}
			project.VMBridgePortState = readPort
			ex.VMBridgePorts = make(map[string]*executor.BridgePortRuntime, len(project.VMBridgePorts))
			for id, port := range project.VMBridgePorts {
				ex.VMBridgePorts[id] = makeRuntime(port)
			}
		}

		if vpcProfile != nil {
			var kernel *securitygroup.Kernel
			namespace, err := vpcProfile.kernelNamespace(os.Getenv("CLAVIRT_STAGE_HOST_NETNS"), project.HostCheck, os.Stat)
			if err != nil {
				fmt.Fprintln(os.Stderr, "project VPC host namespace:", err)
				return 2
			}
			if vpcProfile.ScopedTables {
				kernel, err = securitygroup.NewScopedProjectKernel(namespace, vpcProfile.NFTPath, vpcProfile.NFTSHA256, vpcProfile.Authority)
			} else {
				kernel, err = securitygroup.NewKernel(namespace, vpcProfile.NFTPath, vpcProfile.NFTSHA256)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "project VPC kernel authority:", err)
				return 2
			}
			projectVPC, err := libvirtbackend.NewProjectNetworkRuntime(backend, st, project.Policy, kernel, vpcProfile.NodeID, vpcProfile.Uplink, vpcProfile.Protected)
			if err != nil {
				fmt.Fprintln(os.Stderr, "project VPC runtime:", err)
				return 2
			}
			projectVPC.StageGuestSSHImage = vpcProfile.StageGuestSSHImage
			if vpcProfile.External != nil {
				if err := projectVPC.ConfigureEgress(*vpcProfile.External); err != nil {
					fmt.Fprintln(os.Stderr, "VPC egress:", err)
					return 2
				}
			}
			if vpcProfile.ALB != nil {
				if err := projectVPC.ConfigureProjectALB(*vpcProfile.ALB); err != nil {
					fmt.Fprintln(os.Stderr, "project ALB runtime:", err)
					return 2
				}
			}
			if vpcProfile.ALBPeer != nil {
				if err := projectVPC.ConfigureALBPeer(*vpcProfile.ALBPeer); err != nil {
					fmt.Fprintln(os.Stderr, "shared ALB peer:", err)
					return 2
				}
			}
			for _, peer := range vpcProfile.ALBHTTPPeers {
				if err := projectVPC.ConfigureALBHTTPPeer(peer); err != nil {
					fmt.Fprintln(os.Stderr, "HTTP-only ALB peer:", err)
					return 2
				}
			}
			if err := projectVPC.ConfigureServicePeers(vpcProfile.ServicePeers); err != nil {
				fmt.Fprintln(os.Stderr, "project service peers:", err)
				return 2
			}
			if err := projectVPC.ConfigureGatewayServices(vpcProfile.GatewayServices, vpcProfile.PreviousGatewayServices); err != nil {
				fmt.Fprintln(os.Stderr, "project gateway services:", err)
				return 2
			}
			if err := projectVPC.ConfigurePeerWithdrawal(vpcProfile.RetiringPeers); err != nil {
				fmt.Fprintln(os.Stderr, "project peer withdrawal:", err)
				return 2
			}
			if err := projectVPC.ConfigureColdSubnetStop(vpcProfile.ColdSubnetStop); err != nil {
				fmt.Fprintln(os.Stderr, "project cold subnet stop:", err)
				return 2
			}
			if vpcProfile.PostgreSQL {
				projectVPC.EnableProjectPostgreSQL(vpcProfile.PostgreSQLBackup)
			}
			projectVPC.ConfigureAttachments(project.Attachments)
			projectVPC.ConfigureVMAttachments(project.VMAttachments)
			if len(project.VMBridgePorts) > 0 {
				projectVPC.ConfigureVMAttachmentView(project.VMNetworkAttachments)
			}
			if project.BridgePort != nil {
				projectVPC.ConfigureAttachmentView(project.NetworkAttachments)
			}
			if shutdownProfile != nil {
				legacyProfile := *project
				legacyProfile.SubnetPeerCheck = projectVPC.CheckProjectSubnetBootPeer
				checkLegacy := func() error {
					return legacyProfile.CheckNetwork(backend.ProjectNetworkXML, backend.ImportPeerXML, project.Policy.HostUUID)
				}
				if err := projectVPC.ConfigureLegacyHostShutdown(checkLegacy, legacyProfile.NetworkAttachments); err != nil {
					fmt.Fprintln(os.Stderr, "legacy host shutdown network authority:", err)
					return 2
				}
			}
			if project.WithdrawSSH {
				stored, err := st.ProjectSSH()
				if err != nil || len(stored.Keys) > 0 {
					fmt.Fprintln(os.Stderr, "revoke SSH policy before withdrawal")
					return 2
				}
				projectVPC.WithdrawSSH = true
			}
			if ssh := project.SSHAccess; ssh != nil {
				ex.SSHAccess = executor.NewProjectSSHAccess(backend, ssh.Fingerprints, project.Policy.Authority())
				stored, err := st.ProjectSSH()
				if err != nil {
					fmt.Fprintln(os.Stderr, "SSH policy journal unavailable")
					return 2
				}
				if _, err := provisioner.ProjectSSHKeys(stored.Keys, ssh.Fingerprints); err != nil {
					fmt.Fprintln(os.Stderr, "active SSH keys differ from owner profile")
					return 2
				}
			}
			ex.ProjectNetwork = projectVPC
			ex.HostShutdownProofs = projectVPC
			project.SubnetPeerCheck = projectVPC.CheckProjectSubnetPeer
			bridgeBootSubnetPeerCheck = projectVPC.CheckProjectSubnetBootPeer
			if vpcProfile.RestoreSubnets {
				bootProfile := *project
				bootProfile.SubnetPeerCheck = projectVPC.CheckProjectSubnetBootPeer
				restoreProjectSubnets = func(ctx context.Context) error {
					if err := bootProfile.CheckNetwork(backend.ProjectNetworkXML, backend.ImportPeerXML, project.Policy.HostUUID); err != nil {
						return err
					}
					return projectVPC.RestoreProjectSubnets(ctx)
				}
			}
		}
		if shutdownProfile != nil && vpcProfile == nil {
			proofs, err := libvirtbackend.NewLegacyHostShutdownProofs(backend, st, project.Policy, *nodeID, project.NetworkCheck, project.NetworkAttachments)
			if err != nil {
				fmt.Fprintln(os.Stderr, "legacy host shutdown authority:", err)
				return 2
			}
			ex.HostShutdownProofs = proofs
			restoreProjectSubnets = func(ctx context.Context) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return project.NetworkCheck()
			}
		}
		if shutdownProfile != nil {
			ex.HostShutdownReadiness = func(ctx context.Context, vm domain.VmRecord) error {
				probe, exists := shutdownProfile.Readiness[vm.VmID]
				if !exists {
					return nil
				}
				return probe.check(ctx)
			}
		}
		if liveProfile != nil {
			runtime, err := libvirtbackend.NewLivePrecopyRuntime(*liveProfile, *dbPath, *lockPath, lock.Fd())
			if err != nil {
				fmt.Fprintln(os.Stderr, "live migration wiring:", err)
				return 2
			}
			defer runtime.Close()
			ex.LiveMigration = &executor.LiveMigrationController{Nodes: liveProfile.Nodes, Runtime: runtime}
			ex.AllowLiveMigrateUUID = map[string]struct{}{liveProfile.UUID: {}}
		}
		if project != nil {
			ex.ProjectTransferLookup = backend.LookupProjectTransferSource
		}
		ex.ImportSource = &importvm.Source{NodeID: *nodeID, XML: backend.GetImportXML, ImageInfo: importvm.ProbeImage, PeerXML: backend.ImportPeerXML, PeerChain: importvm.ProbePeerChain,
			Lookup: func(uuid string) (string, string, error) {
				snap, err := adapter.FindByUUID(uuid)
				return snap.Name, snap.State, err
			},
		}
		// No local filesystem destination masquerading as a different compute node.
		// Without explicit pinned nodes, the native migration path remains closed.
		ex.ColdMigrateRuntimeDisabled = true
		ex.ColdMigrateXMLProvider = func(vm domain.VmRecord) (string, error) {
			return backend.GetImportXML(vm.LibvirtUUID)
		}
		if migrationConfig != nil {
			executable, err := os.Executable()
			if err != nil {
				return 1
			}
			worker := libvirtbackend.ColdMigrationWorkerConfig{Executable: executable, MetadataTimeout: *migrationMetadataTimeout, TransferTimeout: *migrationTransferTimeout}
			if err = worker.Validate(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			ex.ColdMigrateNodes = migrationConfig
			ex.ColdMigrateCopyFactory = worker.CopyFactory
			ex.ColdMigrateDefinitionFactory = worker.DefinitionFactory
			ex.ColdMigrateDefinitionSourceGuard = executor.NewColdMigrateDefinitionSourceGuard(*migrationConfig, ex.ImportSource, backend.HostUUID, backend.ColdMigrateSourceBootGuard, backend.ColdMigrateNetworkXML)
			ex.PowerNodes = func(id string) (executor.PowerNode, error) {
				if id == migrationConfig.Source.ID {
					uuid, err := backend.HostUUID()
					return executor.PowerNode{NodeID: id, HostUUID: uuid, Runtime: adapter}, err
				}
				if id == migrationConfig.Destination.ID {
					return libvirtbackend.AcquireColdMigratePowerNode(migrationConfig.Destination)
				}
				return executor.PowerNode{}, fmt.Errorf("power node is not configured")
			}
			probe, err := executor.NewColdMigrateNodeProbe(*migrationConfig, ex.ImportSource, backend.HostUUID, backend.ColdMigrateSourceBootGuard, worker.ObserveDestination, backend.ColdMigrateNetworkXML)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: migration probe: %v\n", prog, err)
				return 2
			}
			ex.ColdMigrateProbe = probe
			ex.ColdMigrateRuntimeDisabled = false
			if restoreParsed != "" && localRestoreConfig == nil {
				hostUUID, err := backend.HostUUID()
				if err != nil {
					fmt.Fprintln(os.Stderr, "restore archive host identity unavailable")
					return 2
				}
				if err = wireColdRestore(ex, *migrationConfig, *nodeID, hostUUID, *restoreArchive, *restoreWork, *restoreStaging, restoreParsed, worker); err != nil {
					fmt.Fprintf(os.Stderr, "%s: restore configuration: %v\n", prog, err)
					return 2
				}
			}
			if recoveryConfig != nil {
				if err = wireColdRecovery(ex, *migrationConfig, *recoveryConfig, *restoreWork, *restoreStaging, worker); err != nil {
					fmt.Fprintf(os.Stderr, "%s: recovery wiring: %v\n", prog, err)
					return 2
				}
			}
			if backupParsed != "" && localBackupConfig == nil && importedBackupConfig == nil {
				hostUUID, err := backend.HostUUID()
				if err != nil {
					fmt.Fprintln(os.Stderr, "backup archive host identity unavailable")
					return 2
				}
				if err = wireColdBackup(ex, *migrationConfig, *nodeID, hostUUID, *backupRoot, backupParsed, worker); err != nil {
					fmt.Fprintf(os.Stderr, "%s: backup collector: %v\n", prog, err)
					return 2
				}
			}
		}
		if localRestoreConfig != nil {
			executable, err := os.Executable()
			if err != nil {
				return 1
			}
			worker := libvirtbackend.ColdMigrationWorkerConfig{Executable: executable, MetadataTimeout: *migrationMetadataTimeout, TransferTimeout: *migrationTransferTimeout}
			hostUUID, err := backend.HostUUID()
			if err != nil {
				fmt.Fprintln(os.Stderr, "local restore host unavailable")
				return 2
			}
			if err = wireLocalColdRestore(ex, *localRestoreConfig, *nodeID, hostUUID, *restoreArchive, *restoreArchiveDirectory, *restoreWork, *restoreStaging, restoreParsed, worker); err != nil {
				fmt.Fprintln(os.Stderr, "local restore:", err)
				return 2
			}
		}
		if handoffConfig != nil {
			executable, err := os.Executable()
			if err != nil {
				return 1
			}
			worker := libvirtbackend.ColdMigrationWorkerConfig{Executable: executable, MetadataTimeout: *migrationMetadataTimeout, TransferTimeout: *migrationTransferTimeout}
			host, err := backend.HostUUID()
			if err != nil {
				fmt.Fprintln(os.Stderr, "handoff local identity unavailable")
				return 2
			}
			if err = wireRecoveryHandoff(ex, *handoffConfig, host, *restoreWork, *restoreStaging, worker); err != nil {
				fmt.Fprintln(os.Stderr, "recovery handoff wiring:", err)
				return 2
			}
		}
		if importedBackupConfig != nil {
			executable, err := os.Executable()
			if err != nil {
				return 1
			}
			worker := libvirtbackend.ColdMigrationWorkerConfig{Executable: executable, MetadataTimeout: *migrationMetadataTimeout, TransferTimeout: *migrationTransferTimeout}
			hostUUID, err := backend.HostUUID()
			if err != nil {
				fmt.Fprintln(os.Stderr, "imported backup host unavailable")
				return 2
			}
			if err = wireImportedColdBackup(ex, *importedBackupConfig, *nodeID, hostUUID, *backupRoot, backupParsed, worker); err != nil {
				fmt.Fprintln(os.Stderr, "imported backup collector:", err)
				return 2
			}
			if policyConfig != nil || policySchedule != nil {
				if err = wireImportedPolicyPower(ex, *importedBackupConfig, adapter, backend.HostUUID); err != nil {
					fmt.Fprintln(os.Stderr, "imported policy power:", err)
					return 2
				}
			}
		}
		if localBackupConfig != nil {
			executable, err := os.Executable()
			if err != nil {
				return 1
			}
			worker := libvirtbackend.ColdMigrationWorkerConfig{Executable: executable, MetadataTimeout: *migrationMetadataTimeout, TransferTimeout: *migrationTransferTimeout}
			hostUUID, err := backend.HostUUID()
			if err != nil {
				fmt.Fprintln(os.Stderr, "local backup host identity unavailable")
				return 2
			}
			if err = wireLocalColdBackup(ex, *localBackupConfig, *nodeID, hostUUID, *backupRoot, backupParsed, worker); err != nil {
				fmt.Fprintf(os.Stderr, "%s: local backup collector: %v\n", prog, err)
				return 2
			}
			if policyConfig != nil || policySchedule != nil {
				if err = wireLocalPolicyPower(ex, *localBackupConfig, adapter, backend.HostUUID); err != nil {
					fmt.Fprintf(os.Stderr, "%s: local policy power: %v\n", prog, err)
					return 2
				}
			}
		}
		pureDenyHost := *denyHostMutate && allowParsed == "" && enrollParsed == ""
		if !pureDenyHost {
			prov := &provisioner.LibvirtDisposable{SSDRoot: *ssdRoot, Ops: backend}
			if project != nil {
				if ex.SSHAccess != nil {
					prov.SSHSeed = ex.ProjectSSHSeed
				}
				prov.PreinstalledQGA = project.PreinstalledQGA
				prov.Attachments = project.Attachments
				prov.VMAttachments = project.VMAttachments
				prov.ProjectSecondaryData = project.Policy.SecondaryData
			}
			if *overlayRoot != "" {
				prov.OverlayRoot = *overlayRoot
				ex.GCRoot = *overlayRoot
				log.Printf("%s overlay-root=%s (lab ENOSPC; base CAS still under storage-root)", prog, *overlayRoot)
			}
			ex.Provisioner = prov
		}
		if *denyHostMutate {
			ex.DenyHostMutate = true
			if allowParsed != "" {
				ex.AllowHostMutateUUID = map[string]struct{}{allowParsed: {}}
			}
			if enrollParsed != "" {
				ex.AllowEnrollUUID = map[string]struct{}{enrollParsed: {}}
			}
			if pureDenyHost && adoptionProfile == nil {
				log.Printf("%s deny-host-mutate=true (libvirt RO open for metrics Inspect; no power/enroll grant or provisioner)", prog)
			} else {
				log.Printf("%s deny-host-mutate=true allow-host-mutate-uuid=%s allow-enroll-uuid=%s", prog, allowParsed, enrollParsed)
			}
		}
		if adoptionProfile != nil {
			hostID, err := backend.HostUUID()
			if err != nil {
				fmt.Fprintln(os.Stderr, "adoption host identity unavailable")
				return 2
			}
			if err = ex.ConfigureAdoption(*adoptionProfile, hostID); err != nil {
				fmt.Fprintln(os.Stderr, "adoption wiring:", err)
				return 2
			}
			log.Printf("%s local adoption grants=%d (import/power only, no provisioner)", prog, len(adoptionProfile.VMs))
		}
		if sgProfile != nil {
			closer, err := wireSecurityGroups(ex, *sgProfile, sgCold)
			if err != nil {
				fmt.Fprintln(os.Stderr, "SG profile wiring:", err)
				return 2
			}
			defer closer.Close()
			// This adds identity to the existing local power route, never a power grant.
			if ex.PowerNodes == nil {
				configured := *sgProfile
				ex.PowerNodes = func(node string) (executor.PowerNode, error) {
					actual, err := backend.HostUUID()
					if err != nil || actual != configured.HostUUID || node != configured.NodeID {
						return executor.PowerNode{}, fmt.Errorf("SG local power backend differs")
					}
					return executor.PowerNode{NodeID: node, HostUUID: actual, Runtime: adapter}, nil
				}
			}
		}
		if migrateParsed != "" {
			ex.AllowColdMigrateUUID = map[string]struct{}{migrateParsed: {}}
			log.Printf("%s allow-cold-migrate-uuid=%s (execution gate remains closed)", prog, migrateParsed)
		}
		if copyProfile != nil {
			hostID, e := backend.HostUUID()
			if e != nil {
				fmt.Fprintln(os.Stderr, "copy host identity unavailable")
				return 2
			}
			binary, e := os.Executable()
			if e != nil {
				return 2
			}
			worker := libvirtbackend.ColdMigrationWorkerConfig{Executable: binary, MetadataTimeout: *migrationMetadataTimeout, TransferTimeout: *migrationTransferTimeout}
			if e = wireCopy(ex, *copyProfile, hostID, *copyGrant, worker); e != nil {
				fmt.Fprintln(os.Stderr, "copy wiring:", e)
				return 2
			}
		}
		if liveProfile != nil {
			previous := ex.PowerNodes
			configured := liveProfile.Nodes
			ex.PowerNodes = func(id string) (executor.PowerNode, error) {
				if id == configured.Destination.ID {
					return libvirtbackend.AcquireColdMigratePowerNode(configured.Destination)
				}
				if previous != nil {
					return previous(id)
				}
				if id == configured.Source.ID {
					host, err := backend.HostUUID()
					if err != nil || host != configured.Source.HostUUID {
						return executor.PowerNode{}, fmt.Errorf("live local power host differs")
					}
					return executor.PowerNode{NodeID: id, HostUUID: host, Runtime: adapter}, nil
				}
				return executor.PowerNode{}, fmt.Errorf("power node not configured")
			}
		}
		policyBootFactory = backend.NewBootPolicy
		if bootPolicyProfile != nil {
			provider, err := backend.NewBootPolicy(*bootPolicyProfile)
			if err != nil {
				fmt.Fprintln(os.Stderr, "boot policy wiring:", err)
				return 2
			}
			ex.ConfiguredBootPolicy = provider
			ex.AllowBootPolicyUUID = map[string]struct{}{*bootPolicyGrant: {}}
		}
		if copyNetworkProfile != nil {
			provider, err := backend.NewCopyNetwork(*copyNetworkProfile)
			if err != nil {
				fmt.Fprintln(os.Stderr, "copy network wiring:", err)
				return 2
			}
			ex.ConfiguredCopyNetwork = provider
			ex.AllowCopyNetworkUUID = map[string]struct{}{*copyNetworkGrant: {}}
		}
		if guestNetworkProfile != nil {
			provider, e := backend.NewGuestNetwork(*guestNetworkProfile)
			if e != nil {
				fmt.Fprintln(os.Stderr, "guest network wiring:", e)
				return 2
			}
			ex.ConfiguredGuestNetwork = provider
			ex.AllowGuestNetworkUUID = map[string]struct{}{*guestNetworkGrant: {}}
		}
		if guestProfile != nil {
			provider, e := backend.NewGuestMaintenance(*guestProfile)
			if e != nil {
				fmt.Fprintln(os.Stderr, "guest maintenance wiring:", e)
				return 2
			}
			ex.ConfiguredGuestMaintenance = provider
			ex.AllowGuestMaintenanceUUID = map[string]struct{}{*guestGrant: {}}
		}
		if seedProfile != nil {
			provider, e := backend.NewSeedRotation(*seedProfile)
			if e != nil {
				fmt.Fprintln(os.Stderr, "seed rotation wiring:", e)
				return 2
			}
			ex.ConfiguredSeedRotation = provider
			ex.AllowSeedRotationUUID = map[string]struct{}{*seedGrant: {}}
		}
	}
	if policyConfig != nil || policySchedule != nil {
		if importedBackupConfig != nil {
			if err := wireImportedPolicyBoot(policyFile, policyConfig, policySchedule, policyBootFactory); err != nil {
				fmt.Fprintln(os.Stderr, "imported policy boot wiring:", err)
				return 2
			}
			ex.AllowPolicyBootUUID = map[string]struct{}{*policyBootUUID: {}}
			ex.AllowBootPolicyUUID = map[string]struct{}{*policyBootUUID: {}}
			if *policyRecoveryUUID != "" {
				ex.AllowPolicyRecoveryUUID = map[string]struct{}{*policyRecoveryUUID: {}}
				ex.AllowPolicyMetadataResolveUUID = map[string]struct{}{*policyRecoveryUUID: {}}
			}
		}
		if ex.ColdBackupCollector == nil || !ex.DenyHostMutate || (policyFile.Publish != nil && policyFile.Publish.Journal != ex.Store.Path()) {
			fmt.Fprintln(os.Stderr, "policy primary/collector unavailable")
			return 2
		}
		c := policyConfig
		if policySchedule != nil {
			if policySchedule.Recurring != nil {
				c = policySchedule.Recurring.Base
			} else {
				c = policySchedule.Windows[0]
			}
		}
		uuid := c.Slot.VMUUID
		ex.BackupPolicyRuntime = policyConfig
		ex.BackupPolicySchedule = policySchedule
		ex.AllowPolicyRunUUID = map[string]struct{}{uuid: {}}
		if policySchedule != nil || policyPublisher != nil || c.PublisherForSlot != nil {
			ex.BackupPolicyPublisher = policyPublisher
			ex.AllowPolicyPublishUUID = map[string]struct{}{uuid: {}}
			ex.AllowPolicyOutcomeUUID = map[string]struct{}{uuid: {}}
			ex.AllowPolicyCaptureUUID = map[string]struct{}{uuid: {}}
			ex.AllowPolicyPowerUUID = map[string]struct{}{uuid: {}}
		}
	}

	if *budgetGB >= 0 {
		ex.Storage = &executor.BoundedBudget{BudgetGB: *budgetGB}
		log.Printf("%s storage budget_gb=%.3f (admission deny; not write ENOSPC)", prog, *budgetGB)
	}
	if offset != 0 {
		log.Printf("%s policy-clock-offset-s=%g (retention constant unchanged)", prog, offset)
	}
	if *faultHoldStage != "" {
		if *faultHoldMarker == "" {
			fmt.Fprintf(os.Stderr, "%s: --fault-hold-marker required with --fault-hold-stage\n", prog)
			return 2
		}
		stage := *faultHoldStage
		marker := *faultHoldMarker
		ex.FaultHold = func(s string) {
			if s != stage {
				return
			}
			_ = os.WriteFile(marker, []byte(s+"\n"), 0o600)
			for {
				time.Sleep(time.Hour)
			}
		}
		log.Printf("%s fault-hold-stage=%s marker=%s", prog, stage, marker)
	}
	var shutdownGate *hostShutdownAdmission
	var shutdownBootID string
	pendingShutdown := false
	var pendingShutdownBoot string
	if project != nil {
		checkpoint, exists, err := st.LoadHostShutdown()
		if err != nil {
			fmt.Fprintln(os.Stderr, "host shutdown state:", err)
			return 1
		}
		pendingShutdown = exists && !checkpoint.Finished()
		if pendingShutdown {
			pendingShutdownBoot = checkpoint.BootID
		}
		if pendingShutdown && (shutdownProfile == nil || !reflect.DeepEqual(shutdownProfile.Dependencies, checkpoint.Dependencies)) {
			fmt.Fprintln(os.Stderr, "unfinished host shutdown requires its recovery profile")
			return 1
		}
		if shutdownProfile != nil {
			raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil {
				fmt.Fprintln(os.Stderr, "host shutdown boot identity unavailable")
				return 1
			}
			shutdownBootID, err = executor.ParseAllowHostMutateUUID(strings.TrimSpace(string(raw)))
			if err != nil || shutdownBootID == "00000000-0000-0000-0000-000000000000" {
				fmt.Fprintln(os.Stderr, "invalid host shutdown boot identity")
				return 1
			}
			shutdownGate = &hostShutdownAdmission{}
			if pendingShutdown {
				if err := shutdownGate.drain(context.Background()); err != nil {
					fmt.Fprintln(os.Stderr, "host shutdown admission:", err)
					return 1
				}
			}
		}
	}
	if emergencyRetirement != nil {
		if pendingShutdown {
			fmt.Fprintln(os.Stderr, "emergency GC refused during host shutdown")
			return 1
		}
		srv := &httpserver.Server{Project: project, API: &httpserver.APIService{Ex: ex}}
		if err := emergencyRetirement(srv); err != nil {
			fmt.Fprintln(os.Stderr, "emergency GC:", err)
			return 1
		}
		return 0
	}
	ops, err := ex.Reconcile()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: reconcile: %v\n", prog, err)
		return 1
	}
	log.Printf("%s reconcile ops=%d lock=%s db=%s", prog, len(ops), *lockPath, *dbPath)
	if restoreProjectSubnets != nil && !pendingShutdown {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		err := restoreProjectSubnets(ctx)
		cancel()
		if err != nil {
			log.Printf("%s project subnet boot requires reconciliation: %v", prog, err)
		} else {
			log.Printf("%s project subnet boot state ready", prog)
		}
	}

	if shutdownProfile != nil && !pendingShutdown {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		count, err := ex.CheckHostShutdown(ctx, shutdownProfile.Dependencies)
		cancel()
		if err != nil {
			log.Printf("%s host shutdown preflight failed: %v", prog, err)
		} else {
			log.Printf("%s host shutdown preflight verified %d domains", prog, count)
		}
	}
	obs, oerr := observability.ResolveBootService(*obsConfig)
	if oerr != nil {
		fmt.Fprintf(os.Stderr, "%s: obs-config: %v\n", prog, oerr)
		return 2
	}
	met := &metrics.Registry{
		Store:         st,
		Host:          ex.Host,
		HostFreshness: 30 * time.Second, // >= shared Prom scrape_interval (15s)
	}
	if tlsProfile == nil {
		if err := loadOperatorUI(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	srv := &httpserver.Server{
		Project:            project,
		Operator:           operatorUI,
		OperatorInterfaces: operatorInterfaces,
		OperatorDomains:    operatorDomains,
		ConsoleBackend:     projectSerial,
		API: &httpserver.APIService{
			Ex:  ex,
			Obs: obs,
		},
		Auth:                   auth,
		Metrics:                met,
		LabDropCreateReplyOnce: *dropCreateReply,
	}
	if *dropCreateReply != "" {
		log.Printf("%s lab-drop-create-reply-once=%s", prog, *dropCreateReply)
	}
	log.Printf("%s listening on %s auth_required=%v (no python fallback)", prog, *bind, auth.Required)
	// Timeouts bound HTTP header/body read and response write — not
	// synchronous executor wall-clock. Client disconnect/timeout does not
	// cancel a journaled operation (A03 residual / A02 wait cancel boundary).
	newHTTPServer := func(address string, handler http.Handler, transport *tls.Config) *http.Server {
		return &http.Server{
			Addr:              address,
			Handler:           handler,
			TLSConfig:         transport,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
	}
	var pkiGate *hostShutdownAdmission
	if localPKI {
		pkiGate = &hostShutdownAdmission{reason: "certificate renewal in progress"}
	}
	localHandler := srv.Handler()
	if pkiGate != nil {
		localHandler = pkiGate.wrap(localHandler)
	}
	if shutdownGate != nil {
		localHandler = shutdownGate.wrap(localHandler)
	}
	hs := newHTTPServer(*bind, localHandler, transportTLS)
	var gcMu sync.Mutex
	var stopGC func()
	startGC := func() {
		gcMu.Lock()
		defer gcMu.Unlock()
		if project == nil || *denyHostMutate || stopGC != nil || shutdownGate != nil && shutdownGate.isClosed() {
			return
		}
		ctx, cancelGC := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.RunRetirementGC(ctx)
		}()
		stopGC = func() { cancelGC(); <-done }
	}
	stopProjectGC := func() {
		gcMu.Lock()
		stop := stopGC
		stopGC = nil
		gcMu.Unlock()
		if stop != nil {
			stop()
		}
	}
	defer stopProjectGC()
	sshCtx, stopSSH := context.WithCancel(context.Background())
	var sshWorker sync.WaitGroup
	defer func() { stopSSH(); sshWorker.Wait() }()
	startSSH := func() {
		if ex.SSHAccess != nil {
			sshWorker.Add(1)
			go func() { defer sshWorker.Done(); ex.RunProjectSSH(sshCtx) }()
		}
	}
	if tlsProfile == nil {
		startGC()
		startSSH()
	}
	activate := func() error {
		if err := st.ActivateProjectTLSProfile(profileVersion, profileDigest, profileMode, profileSuites, profileCategories); err != nil {
			return err
		}
		startGC()
		startSSH()
		return nil
	}
	var serveErr error
	var api *http.Server
	if projectAPITLS != nil {
		apiHandler := srv.ProjectAPIHandler()
		if pkiGate != nil {
			apiHandler = pkiGate.wrap(apiHandler)
		}
		if shutdownGate != nil {
			apiHandler = shutdownGate.wrap(apiHandler)
		}
		api = newHTTPServer(*projectAPIBind, apiHandler, projectAPITLS)
	}
	var lifecycleMu sync.Mutex
	if shutdownGate != nil {
		progress := &hostShutdownConsole{write: writeHostConsole}
		ex.HostShutdownProgress = progress.vm
		controller := &hostShutdownController{
			executor: ex, admission: shutdownGate, bootID: shutdownBootID,
			hostUUID: project.Policy.HostUUID, dependencies: shutdownProfile.Dependencies,
			restore: restoreProjectSubnets, stopGC: stopProjectGC, startGC: startGC,
			shutdownState: logindShutdownState,
		}
		lifecycleCtx, cancelLifecycle := context.WithCancel(context.Background())
		var lifecycleWorkers sync.WaitGroup
		recoveryDone := make(chan struct{})
		if pendingShutdown {
			lifecycleWorkers.Add(1)
			go func() {
				defer lifecycleWorkers.Done()
				defer close(recoveryDone)
				progress.begin("Recovery: checking previous boot")
				defer progress.end()
				for {
					lifecycleMu.Lock()
					var err error
					if pendingShutdownBoot == shutdownBootID {
						err = controller.abandonUntouched(lifecycleCtx)
					} else {
						err = controller.recover(lifecycleCtx)
					}
					lifecycleMu.Unlock()
					if err == nil {
						progress.show("Recovery complete")
						log.Printf("%s host shutdown recovery complete", prog)
						return
					}
					if lifecycleCtx.Err() != nil {
						return
					}
					progress.wait(err)
					log.Printf("%s host shutdown recovery waiting: %v", prog, err)
					select {
					case <-lifecycleCtx.Done():
						return
					case <-time.After(5 * time.Second):
					}
				}
			}()
		}
		lifecycleWorkers.Add(1)
		go func() {
			defer lifecycleWorkers.Done()
			select {
			case <-lifecycleCtx.Done():
				return
			case <-hostShutdownSignals:
			}
			cancelLifecycle()
			shutdownGate.beginStop()
			writeHostConsole("Clavirt: Shutdown requested. Waiting for current operations. Keep power on")
			if pendingShutdown {
				<-recoveryDone
			}
			lifecycleMu.Lock()
			defer lifecycleMu.Unlock()
			progress.begin("Shutdown: checking VM inventory. Keep power on")
			defer progress.end()
			for {
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(shutdownProfile.TimeoutSec)*time.Second)
				state, stateErr := logindShutdownState(ctx)
				var err error
				if stateErr != nil || state != "b true" {
					err = fmt.Errorf("logind shutdown state is %q: %v", state, stateErr)
				} else {
					err = controller.closeAfterShutdown(ctx, func() {
						_ = hs.Close()
						if api != nil {
							_ = api.Close()
						}
					})
				}
				cancel()
				if err == nil {
					progress.show("VMs stopped. Waiting for host shutdown")
					log.Printf("%s host shutdown stopped checkpointed VMs", prog)
					return
				}
				progress.wait(err)
				log.Printf("%s host shutdown waiting for reconciliation: %v", prog, err)
				time.Sleep(5 * time.Second)
			}
		}()
		defer func() {
			cancelLifecycle()
			lifecycleWorkers.Wait()
		}()
	}
	pkiRestart := make(chan struct{}, 1)
	if localPKI {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runLocalPKILifecycle(ctx, *ssdRoot, pkiGate, shutdownGate, &lifecycleMu, st.ListIncompleteOperations, stopProjectGC, startGC, func() {
				pkiRestart <- struct{}{}
				_ = hs.Close()
				if api != nil {
					_ = api.Close()
				}
			})
		}()
		defer func() { cancel(); <-done }()
	}
	if projectAPITLS != nil {
		var beforeServe func() error
		var activeProfile bool
		if tlsProfile != nil {
			beforeServe = activate
			activeProfile, err = st.ProjectTLSProfileActive(profileVersion, profileDigest, profileMode, profileSuites, profileCategories)
			if err != nil {
				fmt.Fprintln(os.Stderr, "project TLS profile state:", err)
				return 2
			}
		}
		serveErr = serveProjectListenersWithListen(hs, api, *projectAPIInterface, beforeServe, activeProfile, listenProjectAPI)
	} else if transportTLS != nil && tlsProfile != nil {
		listener, listenErr := net.Listen("tcp", hs.Addr)
		if listenErr != nil {
			serveErr = listenErr
		} else {
			defer listener.Close()
			if preflightErr := checkProjectHTTPSServer(hs); preflightErr != nil {
				serveErr = preflightErr
			} else if activateErr := activate(); activateErr != nil {
				serveErr = activateErr
			} else {
				serveErr = hs.ServeTLS(listener, "", "")
			}
		}
	} else if transportTLS != nil {
		serveErr = hs.ListenAndServeTLS("", "")
	} else {
		serveErr = hs.ListenAndServe()
	}
	select {
	case <-pkiRestart:
		log.Printf("%s PKI generation published; restart with current certificates", prog)
		return 1 // the existing owner unit restarts on failure
	default:
	}
	if err := serveErr; err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
		return 1
	}
	return 0
}
