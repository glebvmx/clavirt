package httpserver

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/buildinfo"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

type ProjectPrincipal struct {
	Actor     string   `json:"actor"`
	Role      string   `json:"role"`
	TokenFile string   `json:"token_file"`
	VMIDs     []string `json:"vm_ids,omitempty"`
	token     string
}
type ProjectProfile struct {
	WithdrawSSH bool `json:"withdraw_ssh_access,omitempty"`
	SSHAccess   *struct {
		HostUID      uint32   `json:"host_uid"`
		Fingerprints []string `json:"fingerprints"`
	} `json:"ssh_access,omitempty"`
	RetirementRetention *domain.RetirementRetention `json:"retirement_retention,omitempty"`
	HostShutdown        json.RawMessage             `json:"host_shutdown,omitempty"`

	NetworkCheck      func() error                                        `json:"-"`
	HostCheck         func() error                                        `json:"-"`
	CreateCheck       func(string, int) error                             `json:"-"`
	SubnetPeerCheck   func(name, uuid, network, bridge, mac string) error `json:"-"`
	Policy            store.ProjectPolicy                                 `json:"policy"`
	Images            []string                                            `json:"image_digests"`
	PreinstalledQGA   []string                                            `json:"preinstalled_qga_digests,omitempty"`
	Principals        []ProjectPrincipal                                  `json:"principals"`
	VMBridgePorts     map[string]*ProjectBridgePort                       `json:"vm_bridge_ports,omitempty"`
	VMBridgePortState func(*ProjectBridgePort) (string, error)            `json:"-"`
	BridgePort        *ProjectBridgePort                                  `json:"bridge_port,omitempty"`
	BackupPort        *ProjectBackupPort                                  `json:"backup_file_port,omitempty"`
	BridgePortState   func() (string, error)                              `json:"-"`
	Attachments       *provisioner.ProjectAttachments                     `json:"attachments,omitempty"`
	VMAttachments     map[string]*provisioner.ProjectAttachments          `json:"vm_attachments,omitempty"`
	ManagedPostgreSQL *ProjectManagedPostgreSQLProfile                    `json:"managed_postgresql,omitempty"`
}

func (p *ProjectProfile) retirementRetention() domain.RetirementRetention {
	if p.RetirementRetention != nil {
		return *p.RetirementRetention
	}
	return domain.DefaultRetirementRetention()
}

var projectActor = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var projectName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
var projectDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var projectNetworkConnections = regexp.MustCompile(`^<network connections=(?:'[0-9]+'|"[0-9]+")`)

// LoadProjectProfile admits only explicit private operator configuration. It
// never mints credentials, creates networks, adopts a staff DB or changes DATA.
func LoadProjectProfile(path, root, db string) (*ProjectProfile, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := fssecure.ReadOwnerOnlyFile(path)
	if err != nil {
		return nil, fmt.Errorf("project profile unavailable/unsafe")
	}
	var p ProjectProfile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&p) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("invalid project profile")
	}
	if !p.retirementRetention().Valid() {
		return nil, fmt.Errorf("project retirement retention requires positive OS seconds and a DATA deadline at or after the OS deadline")
	}
	if p.Attachments != nil {
		prefix := "p-" + p.Policy.ID + "--"
		if p.Attachments.Validate() != nil || p.Policy.MaxVMs != 1 || p.Policy.NetworkMode == "shared_lan" ||
			p.ManagedPostgreSQL != nil || !strings.HasPrefix(p.Attachments.VMName, prefix) ||
			!projectName.MatchString(strings.TrimPrefix(p.Attachments.VMName, prefix)) {
			return nil, fmt.Errorf("project attachments require a single-VM VPC profile bound to the exact project")
		}
	}
	if err := p.validateVMAttachments(); err != nil {
		return nil, err
	}
	if !p.validBridgePortProfile() || !p.validVMBridgePorts() {
		return nil, fmt.Errorf("invalid pinned project bridge port")
	}
	if !p.validBackupPortProfile() {
		return nil, fmt.Errorf("invalid pinned project backup file port")
	}
	if p.Policy.ValidateJournal(db) != nil || root != p.Policy.StorageRoot {
		return nil, fmt.Errorf("project storage/journal authority mismatch")
	}
	stat, err := os.Lstat(root)
	resolved, rerr := filepath.EvalSymlinks(root)
	if err != nil || rerr != nil || !stat.IsDir() || stat.Mode().Perm()&0022 != 0 || resolved != root || stat.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("project storage root must be private and canonical")
	}
	if len(p.Images) == 0 || len(p.Images) > 64 || len(p.Principals) == 0 || len(p.Principals) > 64 {
		return nil, fmt.Errorf("project images/principals missing or unbounded")
	}
	for _, image := range p.Images {
		if !projectDigest.MatchString(image) {
			return nil, fmt.Errorf("project image must be immutable digest")
		}
	}
	for i, digest := range p.PreinstalledQGA {
		if !slices.Contains(p.Images, digest) || slices.Contains(p.PreinstalledQGA[:i], digest) {
			return nil, fmt.Errorf("preinstalled QGA requires a unique admitted image")
		}
	}
	if p.ManagedPostgreSQL != nil {
		if err := p.ManagedPostgreSQL.validate(p.Images); err != nil {
			return nil, err
		}
	}
	actors := map[string]bool{}
	tokens := map[string]bool{}
	for i := range p.Principals {
		a := &p.Principals[i]
		if !projectActor.MatchString(a.Actor) || actors[a.Actor] || !a.validScope() {
			return nil, fmt.Errorf("invalid/duplicate project principal")
		}
		actors[a.Actor] = true
		b, err := fssecure.ReadOwnerOnlyFile(a.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("project principal credential unavailable/unsafe")
		}
		a.token = strings.TrimSpace(string(b))
		binding := "clavirt:" + p.Policy.ID + ":" + p.Policy.Authority() + ":" + a.Actor + ":"
		secret := strings.TrimPrefix(a.token, binding)
		if !strings.HasPrefix(a.token, binding) || len(secret) < 32 || strings.ContainsAny(a.token, "\r\n\t ") || tokens[secret] {
			return nil, fmt.Errorf("principal credential must bind exact project/actor and be unique")
		}
		tokens[secret] = true
	}
	if p.WithdrawSSH || p.SSHAccess != nil {
		return nil, fmt.Errorf("host access profiles are unavailable in Developer Alpha")
	}
	return &p, nil
}

// vm-operator can inspect and power only the listed existing VMs.
func (a ProjectPrincipal) validScope() bool {
	if a.Role != "vm-operator" {
		return a.VMIDs == nil && (a.Role == "viewer" || a.Role == "operator" || a.Role == "owner")
	}
	if len(a.VMIDs) == 0 || len(a.VMIDs) > 256 {
		return false
	}
	seen := make(map[string]bool, len(a.VMIDs))
	for _, id := range a.VMIDs {
		if !strings.HasPrefix(id, "vm-") || !projectResourceID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func (p *ProjectProfile) principal(r *http.Request) ProjectPrincipal {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || parts[0] != "Bearer" {
		return ProjectPrincipal{Actor: "anonymous", Role: "none"}
	}
	for _, a := range p.Principals {
		if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(a.token)) == 1 {
			return a
		}
	}
	return ProjectPrincipal{Actor: "anonymous", Role: "none"}
}
func (p *ProjectProfile) validateVMAttachments() error {
	if p.VMAttachments == nil {
		return nil
	}
	if len(p.VMAttachments) == 0 || len(p.VMAttachments) > 64 ||
		int64(len(p.VMAttachments)) > p.Policy.MaxVMs || p.Attachments != nil ||
		(p.BridgePort != nil && !p.BridgePort.IsSet()) {
		return fmt.Errorf("per-VM attachments require a project without legacy attachment configuration")
	}
	prefix := "p-" + p.Policy.ID + "--"
	macs := make(map[string]bool)
	sharedLAN := p.Policy.NetworkMode == "shared_lan"
	for name, attachment := range p.VMAttachments {
		if attachment == nil || name != attachment.VMName || len(name) > 63 ||
			!strings.HasPrefix(name, prefix) || !projectName.MatchString(strings.TrimPrefix(name, prefix)) ||
			attachment.ValidateVM() != nil {
			return fmt.Errorf("invalid per-VM attachment for %q", name)
		}
		hasSharedLANPort := false
		for _, port := range attachment.Ports {
			if macs[port.MAC] {
				return fmt.Errorf("duplicate attachment MAC")
			}
			if sharedLAN {
				if port.DHCP4 {
					return fmt.Errorf("shared LAN VM attachments must use static guest configuration")
				}
				if port.Network == p.Policy.Network {
					if port.UUID != p.Policy.NetworkUUID {
						return fmt.Errorf("shared LAN port must pin the existing project LAN UUID")
					}
					hasSharedLANPort = true
				}
				for _, reserved := range p.Policy.LANAddresses {
					if strings.EqualFold(reserved, port.MAC) {
						return fmt.Errorf("attachment MAC already reserved for a legacy LAN VM")
					}
				}
			} else if port.Network == p.Policy.Network {
				return fmt.Errorf("attachment cannot use the project primary network")
			}
			macs[port.MAC] = true
		}
		if sharedLAN && !hasSharedLANPort {
			return fmt.Errorf("shared LAN VM attachments require the existing project LAN port")
		}
	}
	return nil
}

func (p *ProjectProfile) normalizeCreate(body map[string]any, admit bool) error {
	allowed := map[string]bool{"name": true, "ip": true, "mac": true, "image_digest": true, "config_hash": true, "data_protected": true, "client_token": true, "disk_gb": true, "memory_mb": true, "vcpus": true, "data_disk_gb": true, "network_name": true, "gateway": true, "ssh_authorized_keys": true, "dns_servers": true, "start_stopped": true, "subnet_id": true}
	for k := range body {
		if !allowed[k] {
			return fmt.Errorf("unsupported project create field")
		}
	}
	name, ok := body["name"].(string)
	prefix := "p-" + p.Policy.ID + "--"
	if !ok || len(name) > 63 || !strings.HasPrefix(name, prefix) || !projectName.MatchString(strings.TrimPrefix(name, prefix)) {
		return fmt.Errorf("VM name must bind exact project prefix")
	}
	config, ok := body["config_hash"].(string)
	if !ok || len(config) < 1 || len(config) > 128 || strings.ContainsAny(config, "\r\n\x00") {
		return fmt.Errorf("invalid bounded config identity")
	}
	image, _ := body["image_digest"].(string)
	known := false
	for _, x := range p.Images {
		if x == image {
			known = true
		}
	}
	if !projectDigest.MatchString(image) || admit && !known {
		return fmt.Errorf("image is outside project catalog")
	}
	if value, present := body["start_stopped"]; present {
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("start_stopped requires boolean")
		}
	}
	mac, _ := body["mac"].(string)
	_, hasSubnet := body["subnet_id"]
	for _, b := range p.VMBridgePorts {
		if strings.EqualFold(mac, b.Ports[0].MAC) {
			return fmt.Errorf("primary MAC duplicates a reserved VM bridge port")
		}
	}
	for _, other := range p.VMAttachments {
		for _, port := range other.Ports {
			if strings.EqualFold(mac, port.MAC) {
				return fmt.Errorf("primary MAC duplicates a reserved project attachment")
			}
		}
	}
	attachment := p.Attachments
	if p.VMAttachments != nil {
		attachment = p.VMAttachments[name]
	}
	if err := attachment.CheckCreate(name, config, mac, hasSubnet); err != nil {
		return err
	}
	if subnet, present := body["subnet_id"]; present {
		id, ok := subnet.(string)
		if !ok || !projectResourceID(id) || body["start_stopped"] != true {
			return fmt.Errorf("subnet create requires a stable subnet ID and a stopped VM")
		}
		for _, field := range []string{"ip", "mac", "network_name", "gateway"} {
			if _, present := body[field]; present {
				return fmt.Errorf("subnet create derives address, MAC and network from the journal")
			}
		}
	} else {
		ip, err := netip.ParseAddr(fmt.Sprint(body["ip"]))
		cidr, _ := netip.ParsePrefix(p.Policy.CIDR)
		gateway, _ := netip.ParseAddr(p.Policy.Gateway)
		if err != nil || !ip.Is4() || !cidr.Contains(ip) || ip == cidr.Addr() || ip == gateway || projectBroadcast(cidr, ip) {
			return fmt.Errorf("IP outside project network")
		}
		if p.Policy.NetworkMode == "shared_lan" && (p.Policy.LANAddresses[ip.String()] == "" || p.Policy.LANAddresses[ip.String()] != body["mac"]) {
			return fmt.Errorf("IP/MAC outside operator-reserved LAN addresses")
		}
		if network, has := body["network_name"]; has && network != p.Policy.Network {
			return fmt.Errorf("foreign project network")
		}
		if gateway, has := body["gateway"]; has && gateway != p.Policy.Gateway {
			return fmt.Errorf("foreign gateway")
		}
		body["network_name"] = p.Policy.Network
		body["gateway"] = p.Policy.Gateway
	}
	// Explicit positive provisioned sizes enter the existing canonical payload;
	// admission is then reserved transactionally in the durable project journal.
	for key, limit := range map[string]int64{"vcpus": p.Policy.MaxCPU, "memory_mb": p.Policy.MaxMemory, "disk_gb": p.Policy.MaxDisk, "data_disk_gb": p.Policy.MaxDisk} {
		raw, ok := body[key].(float64)
		minimum := float64(1)
		if key == "data_disk_gb" {
			minimum = 0
			if !ok {
				body[key] = float64(0)
				continue
			}
		}
		if !ok || raw < minimum || raw > float64(limit) || raw != float64(int64(raw)) {
			return fmt.Errorf("invalid/beyond-limit project provisioning size")
		}
	}
	if keys, ok := body["ssh_authorized_keys"].([]any); !ok || len(keys) == 0 && p.SSHAccess == nil {
		return fmt.Errorf("project create requires managed SSH seed")
	}
	if token, ok := body["client_token"].(string); !ok || token == "" || len(token) > 256 {
		return fmt.Errorf("original intent token required")
	}
	return nil
}
func projectVMAction(action string) bool {
	switch action {
	case "start", "stop", "quarantine", "retire", "restore":
		return true
	}
	return false
}

func (a ProjectPrincipal) allowsPowerLookup(body map[string]any) bool {
	id, _ := body["vm_id"].(string)
	kind, _ := body["op_type"].(string)
	return (kind == "start" || kind == "stop") && slices.Contains(a.VMIDs, id)
}

func projectPowerBody(body map[string]any) bool {
	_, version := body["expected_version"]
	token, ok := body["client_token"].(string)
	return len(body) == 2 && version && ok && token != "" && len(token) <= 256
}
func (s *Server) serveProject(w http.ResponseWriter, r *http.Request) {
	if serveTenantAssets(w, r) {
		return
	}
	p := s.Project
	principal := p.principal(r)
	actor, role := principal.Actor, principal.Role
	path := r.URL.Path
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	action := "denied"
	egressKind := egressRoute(r.Method, parts)
	networkRead, networkWrite := projectNetworkRoute(r.Method, parts)
	albRead, albWrite := projectALBRoute(r.Method, parts)
	postgresRead, postgresWrite := projectPostgreSQLRoute(r.Method, parts)
	managedPostgreSQLCreate := r.Method == "POST" && path == "/v1/project-managed-postgresql"
	managedPostgreSQLChange := managedPostgreSQLChangeRoute(r.Method, parts, role) && p.ManagedPostgreSQL != nil
	managedPostgreSQLStatus := r.Method == "GET" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "project-managed-postgresql" &&
		projectResourceID(parts[2]) && parts[3] == "status" && p.ManagedPostgreSQL != nil
	databaseEnabled := p.ManagedPostgreSQL != nil && p.ManagedPostgreSQL.AdditionalDatabaseRequests
	childRead, childWrite := managedPostgreSQLChildRoute(r.Method, parts)
	backupEnabled := p.ManagedPostgreSQL != nil && p.ManagedPostgreSQL.BackupRequests
	provisionEnabled := p.ManagedPostgreSQL != nil && p.ManagedPostgreSQL.ProvisionRequests
	provisionPath := len(parts) >= 3 && parts[0] == "v1" && parts[1] == "project-managed-postgresql" && parts[2] == "create-requests"
	restoreEnabled := p.ManagedPostgreSQL != nil && p.ManagedPostgreSQL.RestoreRequests
	restorePath := len(parts) == 4 && parts[0] == "v1" && parts[1] == "project-managed-postgresql"
	backupPath := len(parts) >= 4 && parts[0] == "v1" && parts[1] == "project-managed-postgresql" && projectResourceID(parts[2]) && parts[3] == "backup"
	read := false
	effect := false
	if r.URL.EscapedPath() == path && !strings.HasSuffix(path, "/") {
		switch {
		case path == "/v1/project-ssh-access" && p.SSHAccess != nil && s.API.Ex.SSHAccess != nil && r.URL.RawQuery == "":
			read = r.Method == "GET"
			effect = r.Method == "PUT" && actor == "terraform" && role == "operator"
			action = "project_ssh"
		case role == "owner" && len(parts) == 6 && parts[0] == "v1" && parts[1] == "vms" &&
			projectResourceID(parts[2]) && parts[3] == "volumes" && projectResourceID(parts[4]) &&
			((r.Method == http.MethodGet && parts[5] == "retirement") ||
				(r.Method == http.MethodPost && (parts[5] == "hold" || parts[5] == "release"))):
			read, effect, action = r.Method == http.MethodGet, r.Method == http.MethodPost, "retired_data"
		case r.Method == "POST" && role == "owner" && len(parts) == 6 && parts[0] == "v1" &&
			parts[1] == "vms" && parts[3] == "volumes" && p.Policy.SecondaryData != nil &&
			parts[2] == p.Policy.SecondaryData.VMID &&
			(parts[5] == domain.SecondaryDataCreate && parts[4] == "data-1" ||
				parts[5] == "promote" && parts[4] == domain.SecondaryDataID ||
				parts[5] == "retire-after-promotion" && parts[4] == "data-1"):
			effect, action = true, "project_ssd_volume"
		case r.Method == "POST" && role == "owner" && len(parts) == 4 && parts[0] == "v1" &&
			parts[1] == "vms" && projectResourceID(parts[2]) && parts[3] == "project-transfer-preview":
			read, action = true, "project_transfer_preview"
		case r.Method == "POST" && role == "owner" && len(parts) >= 4 && len(parts) <= 5 && parts[0] == "v1" && parts[1] == "vms" && projectResourceID(parts[2]) && parts[3] == "guest-dns" && (len(parts) == 4 || parts[4] == "resume" || parts[4] == "rollback" || parts[4] == "verify-rollback" || parts[4] == "abort-before" || parts[4] == "verify-abort-before"):
			effect, action = true, "guest_dns"
		case r.Method == "POST" && role == "owner" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "project-networks" && projectResourceID(parts[2]) && parts[3] == "lookup":
			read, action = true, "lookup_project_network"
		case r.Method == http.MethodPost && path == "/v1/project-network-intents/lookup" && (role == "owner" || role == "operator"):
			read, action = true, "lookup_project_network_receipt"
		case egressKind != "":
			read = r.Method == "GET"
			effect = !read
			action = "read_project_egress"
			if effect {
				action = "write_project_egress"
			}
		case networkRead:
			read, action = true, "read_project_network"
		case albRead:
			read, action = true, "read_project_alb"
		case albWrite:
			effect, action = true, "write_project_alb"
		case postgresRead:
			read, action = true, "read_project_postgresql"
		case postgresWrite && role == "owner":
			effect, action = true, "write_project_postgresql"
		case managedPostgreSQLCreate && role == "owner" && p.ManagedPostgreSQL != nil:
			effect, action = true, "create_managed_postgresql"
		case managedPostgreSQLChange:
			effect, action = true, "change_managed_postgresql"
		case managedPostgreSQLStatus:
			read, action = true, "observe_managed_postgresql"
		case databaseEnabled && childRead:
			read, action = true, "read_managed_postgresql_child"
		case databaseEnabled && childWrite && role == "owner":
			effect, action = true, "add_managed_postgresql_database"
		case backupEnabled && backupPath && len(parts) == 4 && r.Method == http.MethodPost:
			effect, action = true, "request_managed_postgresql_backup"
		case backupEnabled && backupPath && len(parts) == 5 && pgBackupOpID.MatchString(parts[4]) && role == "owner":
			read, effect, action = r.Method == http.MethodGet, r.Method == http.MethodPost, "managed_postgresql_backup_owner"
		case provisionEnabled && provisionPath && len(parts) == 3 && r.Method == http.MethodPost:
			effect, action = true, "request_managed_postgresql_provision"
		case provisionEnabled && provisionPath && len(parts) == 4 && pgBackupOpID.MatchString(parts[3]) && role == "owner":
			read, effect, action = r.Method == http.MethodGet, r.Method == http.MethodPost, "managed_postgresql_provision_owner"
		case restoreEnabled && restorePath && parts[3] == "restore" && managedClusterID.MatchString(parts[2]) && r.Method == http.MethodPost:
			effect, action = true, "request_managed_postgresql_restore"
		case restoreEnabled && restorePath && parts[2] == "restore-requests" && pgBackupOpID.MatchString(parts[3]) && role == "owner":
			read, effect, action = r.Method == http.MethodGet, r.Method == http.MethodPost, "managed_postgresql_restore_owner"
		case networkWrite:
			effect, action = true, "write_project_network"
		case r.Method == "GET" && path == "/v1/version" && r.URL.RawQuery == "":
			read, action = true, "read_version"
		case r.Method == "GET" && (path == "/v1/project" || path == "/v1/vms" || path == "/v1/operations"):
			read = true
			action = "read_inventory"
		case r.Method == "GET" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" &&
			projectResourceID(parts[2]) && parts[3] == "ssh-host-key" && r.URL.RawQuery == "":
			read, action = true, "read_guest_host_key"
		case r.Method == "GET" && len(parts) == 5 && parts[0] == "v1" && parts[1] == "project" &&
			parts[2] == "vm-readiness" && r.URL.RawQuery == "":
			read, action = true, "read_vm_readiness"
		case r.Method == "GET" && path == "/v1/project/audit" && role == "owner":
			read = true
			action = "read_audit"
		case r.Method == "GET" && len(parts) == 3 && parts[0] == "v1" && (parts[1] == "vms" || parts[1] == "operations") && projectResourceID(parts[2]):
			read = true
			action = "read_resource"
		case r.Method == "POST" && path == "/v1/operations/lookup":
			read = true
			action = "lookup_intent"
		case r.Method == "POST" && path == "/v1/vms":
			effect = true
			action = "create"
		case r.Method == "POST" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" &&
			parts[3] == string(domain.OpBridgePort) && p.bridgeFor(parts[2]).authorized(actor, role):
			effect, action = true, string(domain.OpBridgePort)
		case r.Method == "POST" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" &&
			parts[3] == string(domain.OpBackupPort) && role == "owner" && p.BackupPort != nil && parts[2] == p.BackupPort.VMID:
			effect, action = true, string(domain.OpBackupPort)
		case r.Method == "POST" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" &&
			parts[3] == "recover-project-port" && role == "owner" && projectResourceID(parts[2]):
			effect, action = true, "recover_project_port"

		case r.Method == "POST" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "operations" && projectResourceID(parts[2]) && parts[3] == "resolve-create" && role == "owner":
			effect = true
			action = "resolve_subnet_create"
		case r.Method == "POST" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && projectResourceID(parts[2]) && (projectVMAction(parts[3]) || parts[3] == string(domain.OpGrowDisk)):
			effect = true
			action = parts[3]
		case r.Method == "POST" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && projectResourceID(parts[2]) && parts[3] == "protect-data" && role == "owner":
			effect = true
			action = "protect_data"
		case r.Method == "POST" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && projectResourceID(parts[2]) && parts[3] == "resume-gc" && role == "owner":
			effect = true
			action = "resume_gc"
		case r.Method == "POST" && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && projectResourceID(parts[2]) && parts[3] == "resolve-blocked" && role == "owner":
			effect = true
			action = "resolve_power"
		}
	}
	permitted := role != "none" && (read || effect && (role == "operator" || role == "owner"))
	if role == "vm-operator" {
		vmRoute := len(parts) >= 3 && parts[1] == "vms" && slices.Contains(principal.VMIDs, parts[2])
		permitted = r.URL.RawQuery == "" && (action == "lookup_intent" ||
			vmRoute && (action == "read_resource" || action == "start" || action == "stop"))
	}

	// The source preview admits project reads only.
	if effect {
		permitted = false
	}

	audit, err := s.API.Ex.Store.BeginProjectAudit(actor, role, action)
	if err != nil {
		writeJSON(w, 503, errProject("unavailable", "actor audit unavailable; no action admitted"))
		return
	}
	w.Header().Set("X-Clavirt-Project", p.Policy.ID)
	w.Header().Set("X-Clavirt-Audit-ID", strconv.FormatInt(audit, 10))
	code := 403
	payload := errProject("policy_deny", "project route/role refused")
	if role == "none" {
		code = 401
		payload = errProject("unauthorized", "project bearer required")
	}
	if permitted {
		body, err := readJSONBody(r)
		if err != nil {
			code = 400
			payload = errProject("usage", "invalid project request")
		} else if role == "vm-operator" && action == "lookup_intent" && !principal.allowsPowerLookup(body) {
			code, payload = 403, errProject("policy_deny", "intent outside principal scope")
		} else {
			valid := true
			resumeStart := false
			managedPostgreSQLLookup := false
			managedPromotionLookup := false
			managedBackupLookup := false
			managedProvisionLookup := false
			managedRestoreLookup := false
			managedDatabaseLookup := false
			if action == "create" {
				valid = p.normalizeCreate(body, true) == nil
				if keys, _ := body["ssh_authorized_keys"].([]any); valid && len(keys) == 0 {
					valid = s.API.Ex.SSHAccess != nil
				}
			}
			if projectVMAction(action) {
				valid = projectPowerBody(body)
				if action == "retire" {
					valid = projectRetireBody(body)
				}
			}
			if action == "retired_data" {
				valid = r.URL.RawQuery == "" && ((read && len(body) == 0) || (effect && projectPowerBody(body)))
			}
			if action == string(domain.OpGrowDisk) {
				valid = validGrowDiskRequest(body, true) && r.URL.RawQuery == ""
			}
			if action == string(domain.OpBridgePort) {
				valid = p.bridgeFor(parts[2]).validRequest(body) && r.URL.RawQuery == ""
			}
			if action == string(domain.OpBackupPort) {
				valid = validBackupPortRequest(body) && r.URL.RawQuery == ""
			}
			if action == "recover_project_port" {
				valid = validProjectPortRecoveryRequest(body) && r.URL.RawQuery == ""
			}
			if action == "protect_data" {
				valid = protectDataBody(body) && r.URL.RawQuery == ""
			}
			if action == "lookup_intent" {
				kind, _ := body["op_type"].(string)
				request, ok := body["request"].(map[string]any)
				managedPostgreSQLLookup = kind == string(store.OpProjectManagedPostgreSQL)
				managedPromotionLookup = kind == "managed_postgresql_promote"
				managedBackupLookup = kind == string(store.OpManagedPostgreSQLBackupRequest)
				managedProvisionLookup = kind == string(store.OpManagedPostgreSQLCreateRequest)
				managedRestoreLookup = kind == string(store.OpManagedPostgreSQLRestoreRequest)
				managedDatabaseLookup = kind == "managed_postgresql_add_database" || kind == "managed_postgresql_create_child"
				valid = ok
				if managedPostgreSQLLookup || managedProvisionLookup {
					valid = valid && len(body) == 2
				} else if managedPromotionLookup || managedBackupLookup || managedRestoreLookup || managedDatabaseLookup {
					cluster, ok := body["cluster_id"].(string)
					valid = valid && ok && projectResourceID(cluster) && len(body) == 3
				} else if valid && kind == "create" {
					valid = p.normalizeCreate(request, false) == nil
				} else if valid && kind == string(domain.OpGrowDisk) {
					valid = validGrowDiskRequest(request, false)
				} else if valid && kind == string(domain.OpProtectData) {
					valid = role == "owner" && protectDataBody(request)
				} else if valid {
					valid = projectVMAction(kind) && (projectPowerBody(request) || kind == "retire" && projectRetireBody(request))
				}
			}
			if action == "resolve_power" {
				id, ok := body["blocked_operation_id"].(string)
				_, version := body["expected_version"]
				retry, _ := body["retry_guest_shutdown"].(bool)
				valid = (len(body) == 2 || len(body) == 3 && retry) && version && ok && projectResourceID(id)
				if valid {
					op, err := s.API.Ex.Store.GetOperation(id)
					valid = err == nil && op.VmID == parts[2] && (op.OpType == "stop" || op.OpType == "start" && !retry)
					resumeStart = valid && op.OpType == "start"
				}
			}
			if action == "resume_gc" {
				id, ok := body["operation_id"].(string)
				raw, numeric := body["expected_version"].(float64)
				valid = len(body) == 2 && ok && projectResourceID(id) && numeric &&
					raw > 0 && raw == float64(int(raw)) && r.URL.RawQuery == ""
			}
			if action == "resolve_subnet_create" {
				valid = len(body) == 0 && r.URL.RawQuery == ""
			}
			authorityUnavailable := valid && effect && (p.HostCheck == nil || p.HostCheck() != nil)
			networkUnavailable := valid && !authorityUnavailable && (action == "create" || action == "start" || action == "create_managed_postgresql" || resumeStart) && (p.NetworkCheck == nil || p.NetworkCheck() != nil)
			imageUnavailable := false
			if valid && action == "create" && !authorityUnavailable && !networkUnavailable {
				image, _ := body["image_digest"].(string)
				disk, _ := body["disk_gb"].(float64)
				imageUnavailable = p.CreateCheck == nil || p.CreateCheck(image, int(disk)) != nil
			}
			if authorityUnavailable || networkUnavailable || imageUnavailable {
				code = 503
				payload = errProject("unavailable", "project admission authority unavailable; no lifecycle intent admitted")
			} else if !valid {
				code = 400
				payload = errProject("usage", "request outside project provisioning/network authority")
			} else if action == "read_vm_readiness" {
				code, payload = p.vmReadiness(parts[3], parts[4])
			} else if action == "read_guest_host_key" {
				code, payload = s.projectGuestHostKey(parts[2])
			} else if action == "project_ssh" {
				code, payload = s.projectSSH(effect, body)
			} else if action == "read_version" {
				code, payload = 200, buildinfo.Current()
			} else if path == "/v1/project" {
				usage, uerr := s.API.Ex.Store.ProjectUsage()
				if uerr != nil {
					code = 503
					payload = errProject("unavailable", "quota state unavailable")
				} else {
					code = 200
					payload = map[string]any{"managed_create_contract": "v2-stopped", "dns_create_contract": "v1", "project_id": p.Policy.ID, "authority_sha256": p.Policy.Authority(), "actor": actor, "role": role, "host_mode": projectHostMode(p.Policy.HostUUID), "image_digests": p.Images, "network": map[string]string{"name": p.Policy.Network, "cidr": p.Policy.CIDR, "gateway": p.Policy.Gateway, "mode": p.Policy.NetworkMode}, "lan_addresses": p.Policy.LANAddresses, "vm_retirement_contract": domain.RetiredDataGCContract, "vm_retirement_empty_data": true, "quota_retention": "retirement releases compute at quarantine; system disk and unclaimed DATA after their recorded GC deadlines", "usage": usage, "limits": map[string]int64{"vm_slots": p.Policy.MaxVMs, "vcpus": p.Policy.MaxCPU, "memory_mb": p.Policy.MaxMemory, "disk_gb": usage.DiskLimit}}
					payload["offline_seed_contract"] = "v1"
					payload["vm_readiness_contract"] = "v1"
					if len(p.PreinstalledQGA) != 0 {
						payload["preinstalled_qga_digests"] = p.PreinstalledQGA
					}
					if p.SSHAccess != nil && s.API.Ex.SSHAccess != nil {
						payload["ssh_access_contract"] = "v1"
						payload["project_ssh_seed_contract"] = "v1"
					}
					if s.API.Ex.ProjectDiskGrowConfigured() {
						payload["os_disk_grow_contract"] = "v1-online"
						payload["data_disk_grow_contract"] = "v1-online"
					}
					if p.BridgePort != nil {
						payload["bridge_port_profile_sha256"] = p.BridgePort.Hash()
					}
					if len(p.VMBridgePorts) > 0 {
						hashes := make(map[string]string, len(p.VMBridgePorts))
						for id, b := range p.VMBridgePorts {
							hashes[id] = b.Hash()
						}
						payload["vm_bridge_port_profile_sha256"] = hashes
					}
					if s.API.Ex.ProjectSubnetVMConfigured() {
						payload["subnet_create_contract"] = "v1-closed"
						if p.Attachments != nil {
							payload["project_attachment_config_hash"] = p.Attachments.ConfigHash()
						} else if len(p.VMAttachments) > 0 {
							hashes := make(map[string]string, len(p.VMAttachments))
							for name, attachment := range p.VMAttachments {
								hashes[name] = attachment.ConfigHash()
							}
							payload["project_vm_attachment_config_hashes"] = hashes
						}
					}
					retention := p.retirementRetention()
					retention.DataSeconds = domain.RetiredDataRetentionSeconds
					payload["retirement_retention"] = retention
					if p.ManagedPostgreSQL != nil {
						payload["managed_postgresql_contract"] = "v1"
						if databaseEnabled {
							payload["managed_postgresql_database_contract"] = "v1"
							payload["managed_postgresql_child_contract"] = "v1"
						}
						if backupEnabled {
							payload["managed_postgresql_backup_contract"] = "v1"
						}
						if provisionEnabled {
							payload["managed_postgresql_provision_contract"] = "v1"
						}
						if restoreEnabled {
							payload["managed_postgresql_restore_contract"] = "v1"
						}
					}
				}
			} else if path == "/v1/project/audit" {
				rows, aerr := s.API.Ex.Store.ProjectAudit()
				if aerr != nil {
					code = 503
					payload = errProject("unavailable", "audit read unavailable")
				} else {
					code = 200
					payload = map[string]any{"audit": rows}
				}
			} else {
				if action == string(domain.OpBridgePort) || action == string(domain.OpBackupPort) || action == "recover_project_port" || action == "create" || action == "protect_data" || action == string(domain.OpGrowDisk) || projectVMAction(action) || (action == "retired_data" && effect) {
					p.bindIntent(body, actor)
				} else if action == "lookup_intent" && !managedPostgreSQLLookup && !managedPromotionLookup && !managedBackupLookup && !managedProvisionLookup && !managedRestoreLookup && !managedDatabaseLookup {
					p.bindIntent(body["request"].(map[string]any), actor)
				}
				handle := path
				if r.URL.RawQuery != "" {
					handle += "?" + r.URL.RawQuery
				}
				if action == "project_ssd_volume" {
					token, ok := body["client_token"].(string)
					_, targetGiven := body["target"]
					_, serialGiven := body["serial"]
					if !ok || token == "" || len(token) > 128 || r.URL.RawQuery != "" || targetGiven || serialGiven {
						code, payload = 400, errProject("usage", "original SSD DATA intent is required")
					} else {
						p.bindIntent(body, actor)
						if parts[5] == "retire-after-promotion" && (p.HostCheck == nil || p.HostCheck() != nil) {
							code, payload = 503, errProject("unavailable", "project host authority unavailable")
						} else {
							code, payload = s.API.handleVolume(r.Context(), parts[2], parts[4], parts[5], body)
						}
					}
				} else if action == "project_transfer_preview" {
					version, err := expectVersion(body)
					uuid, validUUID := body["vm_uuid"].(string)
					switch {
					case err != nil || len(body) != 2 || !validUUID || !bridgeVMUUID.MatchString(uuid) || r.URL.RawQuery != "":
						code, payload = 400, errProject("usage", "exact source VM UUID and version required")
					case p.HostCheck == nil || p.HostCheck() != nil:
						code, payload = 503, errProject("unavailable", "project host authority unavailable")
					default:
						preview, err := s.API.Ex.PreviewProjectTransfer(r.Context(), parts[2], uuid, version)
						if err != nil {
							code, payload = mapErr(err)
						} else {
							code, payload = 200, map[string]any{"source_authority": p.Policy.Authority(), "source_host_uuid": p.Policy.HostUUID, "preview": preview}
						}
					}
				} else if action == "guest_dns" {
					code, payload = s.projectGuestDNS(r, parts, body, actor)
				} else if action == "retired_data" {
					code, payload = s.projectRetiredData(r.Context(), parts[2], parts[4], parts[5], body)
				} else if action == "retire" || action == "restore" {
					code, payload = s.projectRetirementAction(action, parts[2], body)
				} else if action == string(domain.OpGrowDisk) {
					version, _ := expectVersion(body)
					size := int(body["size_gb"].(float64))
					mode, _ := body["reconcile"].(string)
					volumeID, _ := body["volume_id"].(string)
					op, err := s.API.Ex.ExecuteGrowDisk(r.Context(), parts[2], version, size, body["client_token"].(string), mode, volumeID)
					code, payload = opResult(op, err)
				} else if action == string(domain.OpBridgePort) {
					version, _ := expectVersion(body)
					op, err := s.API.Ex.ExecuteBridgePort(r.Context(), parts[2], version, body["client_token"].(string), body["present"].(bool), body["reconcile"] == "observe")
					code, payload = opResult(op, err)
				} else if action == string(domain.OpBackupPort) {
					version, _ := expectVersion(body)
					mode, _ := body["reconcile"].(string)
					op, err := s.API.Ex.ExecuteBackupPort(r.Context(), parts[2], version, body["client_token"].(string), body["present"].(bool), mode)
					code, payload = opResult(op, err)
				} else if action == "resolve_power" && body["retry_guest_shutdown"] == true {
					version, err := expectVersion(body)
					if err != nil {
						code, payload = 400, errProject("usage", "expected VM version required")
					} else {
						op, err := s.API.Ex.ResolveBlocked(executor.ResolveBlockedSpec{VmID: parts[2],
							OperationID: body["blocked_operation_id"].(string), ExpectedVersion: version, RetryGuestShutdown: true})
						code, payload = opResult(op, err)
					}
				} else if action == "recover_project_port" {
					version, _ := expectVersion(body)
					mode, _ := body["reconcile"].(string)
					request := store.ProjectPortRecoveryRequest{VMID: parts[2], UUID: body["vm_uuid"].(string), Version: version, SubnetVersion: int(body["expected_subnet_version"].(float64)), VPCVersion: int(body["expected_vpc_version"].(float64)), Action: body["action"].(string), Token: body["client_token"].(string)}
					op, err := s.API.Ex.ExecuteProjectPortRecovery(r.Context(), request, mode)
					code, payload = opResult(op, err)
				} else if action == "protect_data" {
					version, _ := expectVersion(body)
					op, err := s.API.Ex.ProtectLegacyData(r.Context(), parts[2], body["volume_id"].(string), version, body["client_token"].(string))
					code, payload = opResult(op, err)
				} else if action == "resume_gc" {
					version, _ := expectVersion(body)
					op, err := s.API.Ex.ResumeRetiredGC(parts[2], body["operation_id"].(string), version)
					code, payload = opResult(op, err)
				} else if action == "resolve_subnet_create" {
					op, vm, err := s.API.Ex.ResolveProjectSubnetCreate(r.Context(), parts[2])
					code, payload = opResult(op, err)
					if err == nil {
						payload["vm"] = vmToMap(vm)
					}
				} else if action == "lookup_project_network_receipt" {
					code, payload = s.lookupProjectNetworkReceipt(r, body, actor)
				} else if action == "lookup_project_network" {
					code, payload = s.lookupProjectNetworkIntent(r, parts[2], body, actor)
				} else if egressKind != "" {
					code, payload = s.projectEgressRequest(r, parts, egressKind, body, actor)
				} else if networkRead || networkWrite {
					code, payload = s.projectNetworkRequest(r, parts, body, actor)
				} else if albRead || albWrite {
					code, payload = s.projectALBRequest(r, parts, body, actor)
				} else if postgresRead || postgresWrite {
					code, payload = s.projectPostgreSQLRequest(r, parts, body, actor)
				} else if managedPostgreSQLLookup {
					code, payload = s.lookupManagedPostgreSQLRequest(r, body["request"].(map[string]any), actor, role)
				} else if managedDatabaseLookup {
					code, payload = s.managedPostgreSQLDatabaseRequest(w, r, body["cluster_id"].(string), body["request"].(map[string]any), actor, role, true, "")
				} else if action == "read_managed_postgresql_child" {
					code, payload = s.readManagedPostgreSQLChild(r, parts, body)
				} else if action == "add_managed_postgresql_database" {
					code, payload = s.managedPostgreSQLDatabaseRequest(w, r, parts[2], body, actor, role, false, parts[3])
				} else if managedPromotionLookup {
					code, payload = s.lookupManagedPostgreSQLPromotion(r, body["cluster_id"].(string), body["request"].(map[string]any), actor, role)
				} else if managedBackupLookup {
					code, payload = s.managedPostgreSQLBackupRequest(r, body["cluster_id"].(string), body["request"].(map[string]any), actor, role, true)
				} else if action == "request_managed_postgresql_backup" {
					code, payload = s.managedPostgreSQLBackupRequest(r, parts[2], body, actor, role, false)
				} else if action == "managed_postgresql_backup_owner" {
					code, payload = s.managedPostgreSQLBackupOwner(r, parts[2], parts[4], body)
				} else if managedProvisionLookup {
					code, payload = s.requestManagedPostgreSQLProvision(r, body["request"].(map[string]any), actor, role, true)
				} else if action == "request_managed_postgresql_provision" {
					code, payload = s.requestManagedPostgreSQLProvision(r, body, actor, role, false)
				} else if action == "managed_postgresql_provision_owner" {
					code, payload = s.managedPostgreSQLProvisionOwner(r, parts[3], body, actor)
				} else if managedRestoreLookup {
					code, payload = s.requestManagedPostgreSQLRestore(r, body["cluster_id"].(string), body["request"].(map[string]any), actor, role, true)
				} else if action == "request_managed_postgresql_restore" {
					code, payload = s.requestManagedPostgreSQLRestore(r, parts[2], body, actor, role, false)
				} else if action == "managed_postgresql_restore_owner" {
					code, payload = s.managedPostgreSQLRestoreOwner(r, parts[3], body, actor)
				} else if action == "create_managed_postgresql" {
					code, payload = s.createManagedPostgreSQLRequest(w, r, body, actor)
				} else if action == "change_managed_postgresql" {
					code, payload = s.changeManagedPostgreSQLRequest(w, r, parts[2], body, actor)
				} else if action == "observe_managed_postgresql" {
					code, payload = s.observeManagedPostgreSQLRequest(r, parts[2], body)
				} else {
					code, payload = s.API.HandleContext(r.Context(), r.Method, handle, body)
				}
				if code == 200 && r.Method == http.MethodGet && len(parts) == 3 && parts[1] == "vms" {
					if err := s.projectCreateMetadata(payload, parts[2]); err != nil {
						code = 503
						payload = errProject("unavailable", "managed creation metadata unavailable")
					}
				}
				sanitizeProjectOperations(payload)
				if code >= 400 {
					safe := errProject(projectRefusalCode(payload), "project API refused or unavailable; retain original intent")
					if marker, ok := payload["intent_lookup_contract"]; ok {
						safe["intent_lookup_contract"] = marker
					}
					if marker, ok := payload["project_network_lookup_contract"]; ok {
						safe["project_network_lookup_contract"] = marker
					}
					payload = safe
				}
			}
		}
	}
	operation := ""
	if op, ok := payload["operation"].(map[string]any); ok {
		operation, _ = op["operation_id"].(string)
	}
	if err := s.API.Ex.Store.FinishProjectAudit(audit, code, operation); err != nil {
		writeJSON(w, 503, errProject("unavailable", "audit completion unknown; reconcile original intent, do not retry blindly"))
		return
	}
	writeJSON(w, code, payload)
}
func (s *Server) projectRetirementAction(action, vmID string, body map[string]any) (int, map[string]any) {
	version, err := expectVersion(body)
	if err != nil {
		return 400, errProject("usage", "expected VM version required")
	}
	token := body["client_token"].(string)
	ex := s.API.Ex
	if action == "retire" {
		op, err := ex.Retire(vmID, version, token, s.Project.retirementRetention(), domain.RetiredDataGCContract)
		return opResult(op, err)
	}
	vm, err := ex.Store.GetVM(vmID)
	if err != nil {
		return mapErr(err)
	}
	if !vm.RetainDataRetirement {
		// A completed restore cleared the marker. A replay may observe its
		// original success, but cannot restore an unrelated quarantine.
		op, err := ex.LookupPowerIntent(domain.OpRestore, vmID, version, token)
		if err == nil && op.Status == domain.OpSucceeded {
			return opResult(op, nil)
		}
		return 403, errProject("policy_deny", "retained VM retirement required")
	}
	op, err := ex.Restore(vmID, version, token)
	return opResult(op, err)
}

func projectRetireBody(body map[string]any) bool {
	if len(body) != 3 || body["retirement_contract"] != domain.RetiredDataGCContract {
		return false
	}
	return projectPowerBody(map[string]any{"expected_version": body["expected_version"], "client_token": body["client_token"]})
}

func projectResourceID(id string) bool {
	return len(id) > 0 && len(id) <= 256 && regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`).MatchString(id)
}

func validGrowDiskRequest(body map[string]any, allowObserve bool) bool {
	token, ok := body["client_token"].(string)
	if !ok || strings.TrimSpace(token) == "" || len(token) > 256 {
		return false
	}
	for _, key := range []string{"expected_version", "size_gb"} {
		n, ok := body[key].(float64)
		if !ok || n < 1 || n >= 1<<53 || n != float64(int(n)) {
			return false
		}
	}
	fields := 3
	if volume, present := body["volume_id"]; present {
		id, ok := volume.(string)
		if !ok || !projectResourceID(id) {
			return false
		}
		fields++
	}
	if mode, present := body["reconcile"]; present {
		if !allowObserve || mode != "observe" {
			return false
		}
		fields++
	}
	return len(body) == fields
}

func protectDataBody(body map[string]any) bool {
	id, idOK := body["volume_id"].(string)
	version, numeric := body["expected_version"].(float64)
	token, tokenOK := body["client_token"].(string)
	return len(body) == 3 && idOK && projectResourceID(id) &&
		numeric && version > 0 && version == float64(int(version)) &&
		tokenOK && strings.TrimSpace(token) != "" && len(token) <= 256
}
func errProject(code, message string) map[string]any {
	return map[string]any{"error": map[string]any{"code": code, "message": message}}
}

// ValidateNetworkXML uses existing libvirt read-only active/persistent network
// inventory. No create/activate/repair fallback. Shared LAN requires explicit policy.
func (p *ProjectProfile) ValidateNetworkXML(text, host string) error {
	// libvirt adds a volatile root counter when a guest uses this network.
	// Keep the existing definition pin and every other byte/authority check.
	stable := projectNetworkConnections.ReplaceAllString(text, "<network")
	if host != p.Policy.HostUUID || fmt.Sprintf("%x", sha256.Sum256([]byte(text))) != p.Policy.NetworkXMLSHA256 && fmt.Sprintf("%x", sha256.Sum256([]byte(stable))) != p.Policy.NetworkXMLSHA256 {
		return fmt.Errorf("project host/network metadata pin changed")
	}
	var spec struct {
		Name     string `xml:"name"`
		UUID     string `xml:"uuid"`
		Metadata struct {
			Owners []struct {
				ID        string `xml:"id,attr"`
				Authority string `xml:"authority,attr"`
			} `xml:"urn:clavirt:project:v1 project"`
		} `xml:"metadata"`
		IPv6    string `xml:"ipv6,attr"`
		Forward *struct {
			Mode string `xml:"mode,attr"`
		} `xml:"forward"`
		Bridge struct {
			Name string `xml:"name,attr"`
		} `xml:"bridge"`
		Portgroups []struct{} `xml:"portgroup"`
		IP         []struct {
			Address string `xml:"address,attr"`
			Family  string `xml:"family,attr"`
			Mask    string `xml:"netmask,attr"`
			Prefix  string `xml:"prefix,attr"`
		} `xml:"ip"`
	}
	if xml.Unmarshal([]byte(text), &spec) != nil || spec.Name != p.Policy.Network || spec.UUID != p.Policy.NetworkUUID || spec.Bridge.Name == "" || len(spec.Portgroups) != 0 {
		return fmt.Errorf("project network identity/bridge changed")
	}
	if p.Policy.NetworkMode == "shared_lan" {
		if spec.Forward == nil || spec.Forward.Mode != "bridge" || len(spec.IP) != 0 || len(spec.Metadata.Owners) != 0 || spec.IPv6 == "yes" {
			return fmt.Errorf("shared LAN requires exact operator-owned bridge-only network")
		}
		return nil
	}
	if len(spec.Metadata.Owners) != 1 || spec.Metadata.Owners[0].ID != p.Policy.ID || spec.Metadata.Owners[0].Authority != p.Policy.Authority() || spec.Forward != nil || spec.IPv6 == "yes" || len(spec.IP) != 1 {
		return fmt.Errorf("project network is not pinned isolated IPv4 bridge")
	}
	ip := spec.IP[0]
	if ip.Address != p.Policy.Gateway || (ip.Family != "" && ip.Family != "ipv4") {
		return fmt.Errorf("project network gateway/family changed")
	}
	bits := -1
	if ip.Prefix != "" {
		bits, _ = strconv.Atoi(ip.Prefix)
	} else if mask := net.ParseIP(ip.Mask); mask != nil && mask.To4() != nil {
		bits, _ = net.IPMask(mask.To4()).Size()
	}
	address, err := netip.ParseAddr(ip.Address)
	if err != nil || bits < 16 || bits > 30 || netip.PrefixFrom(address, bits).Masked().String() != p.Policy.CIDR {
		return fmt.Errorf("project network subnet changed")
	}
	return nil
}

func (p *ProjectProfile) bindIntent(body map[string]any, actor string) {
	token, _ := body["client_token"].(string)
	body["client_token"] = p.intentToken(actor, token)
}

func (p *ProjectProfile) intentToken(actor, token string) string {
	return fmt.Sprintf("u01:%s:%s:%x", p.Policy.Authority(), actor, sha256.Sum256([]byte(token)))
}
func sanitizeProjectOperations(payload map[string]any) {
	clean := func(op map[string]any) {
		for key := range op {
			switch key {
			case "operation_id", "op_type", "vm_id", "status", "stage", "error_code", "created_at", "updated_at":
			default:
				delete(op, key)
			}
		}
	}
	if op, ok := payload["operation"].(map[string]any); ok {
		clean(op)
	}
	if ops, ok := payload["operations"].([]any); ok {
		for _, raw := range ops {
			if op, ok := raw.(map[string]any); ok {
				clean(op)
			}
		}
	}
}

// ResolveScopedAuth keeps the staff path unchanged. Project mode never reads or
// accepts the ambient personal bearer/cookie; only profile-bound actor files.
func ResolveScopedAuth(host, mode, tokenFile, profileFile, root, db string) (AuthConfig, *ProjectProfile, error) {
	if profileFile == "" {
		auth, err := ResolveAuth(host, mode, tokenFile, nil)
		return auth, nil, err
	}
	auth := AuthConfig{Required: true, BindHost: host}
	if mode != "on" || !auth.IsLoopback() || tokenFile != "" {
		return auth, nil, fmt.Errorf("project profile requires auth=on, loopback and profile actor credentials only")
	}
	p, err := LoadProjectProfile(profileFile, root, db)
	return auth, p, err
}
func ValidateProjectFlags(fs *flag.FlagSet, p *ProjectProfile) error {
	if p == nil {
		return nil
	}
	if err := ValidateProjectFlagNames(fs); err != nil {
		return err
	}
	lock := fs.Lookup("owner-lock")
	if lock == nil || lock.Value.String() == "" || p.Policy.Validate(lock.Value.String()) != nil || lock.Value.String() != fs.Lookup("db").Value.String()+".owner.lock" {
		return fmt.Errorf("project requires an owner lock inside its private storage root")
	}
	if uri := fs.Lookup("libvirt-uri"); uri != nil && uri.Value.String() != "qemu:///system" {
		return fmt.Errorf("project native host must be local system libvirt")
	}
	return nil
}

func ValidateProjectFlagNames(fs *flag.FlagSet) error {
	allowed := map[string]bool{"project-profile": true, "project-vpc-profile": true, "db": true, "bind": true, "auth": true, "storage-root": true, "ssd-root": true, "owner-lock": true, "libvirt-uri": true, "node-id": true, "lab-fake-host": true, "deny-host-mutate": true, "tls-cert-file": true, "tls-key-file": true}
	for _, name := range []string{"project-api-bind", "project-api-interface", "project-api-cert-file", "project-api-key-file", "project-tls-crypto-profile"} {
		allowed[name] = true
	}
	var invalid bool
	fs.Visit(func(f *flag.Flag) {
		if !allowed[f.Name] {
			invalid = true
		}
	})
	if invalid {
		return fmt.Errorf("project profile does not admit staff/maintenance/worker grants or alternate profiles")
	}
	return nil
}
func (p *ProjectProfile) CheckNetwork(lookup func(string, string) (string, error), peerXML func() ([]string, error), host string) error {
	text, err := lookup("network", p.Policy.Network)
	if err != nil {
		return fmt.Errorf("project network inventory unavailable")
	}
	if err := p.ValidateNetworkXML(text, host); err != nil {
		return err
	}
	var spec struct {
		Bridge struct {
			Name string `xml:"name,attr"`
		} `xml:"bridge"`
	}
	if xml.Unmarshal([]byte(text), &spec) != nil {
		return fmt.Errorf("project network bridge unavailable")
	}
	bridge, err := lookup("bridge", spec.Bridge.Name)
	if err != nil || bridge != text {
		return fmt.Errorf("project bridge is ambiguous or metadata changed")
	}

	if p.Attachments != nil {
		if err := p.Attachments.CheckNetworks(lookup); err != nil {
			return err
		}
	}
	reservedMAC := make(map[string]string)
	for name, attachment := range p.VMAttachments {
		if err := attachment.CheckNetworks(lookup); err != nil {
			return err
		}
		for _, port := range attachment.Ports {
			reservedMAC[port.MAC] = name
		}
	}
	type extraPort struct {
		uuid string
		view *provisioner.ProjectAttachments
		seen bool
	}
	extra := map[string]*extraPort{}
	for _, b := range p.VMBridgePorts {
		if err := b.Attachment().CheckNetworks(lookup); err != nil {
			return err
		}
		view, err := p.VMNetworkAttachments(b.VMName)
		if err != nil {
			return err
		}
		extra[b.VMName] = &extraPort{uuid: b.UUID, view: view}
		reservedMAC[b.Ports[0].MAC] = b.VMName
	}
	var bridgePortHash string
	if p.BridgePort != nil {
		if p.BridgePortState == nil {
			return fmt.Errorf("pinned bridge port journal binding unavailable")
		}
		var err error
		bridgePortHash, err = p.BridgePortState()
		if err != nil || (bridgePortHash != "" && bridgePortHash != p.BridgePort.Hash()) {
			return fmt.Errorf("pinned bridge port journal binding differs")
		}
		if (bridgePortHash != "" || p.BridgePort.IsSet()) && p.BridgePort.Attachment().CheckNetworks(lookup) != nil {
			return fmt.Errorf("pinned bridge port network is unavailable")
		}
	}
	if peerXML == nil {
		return fmt.Errorf("project network peer ownership unavailable")
	}
	peers, err := peerXML()
	if err != nil {
		return fmt.Errorf("project peer inventory unavailable")
	}
	bridgeTargetSeen := false
	for _, text := range peers {
		var guest struct {
			ID   int    `xml:"id,attr"`
			Name string `xml:"name"`
			UUID string `xml:"uuid"`

			Disks []struct {
				Source struct {
					File string `xml:"file,attr"`
					Dev  string `xml:"dev,attr"`
				} `xml:"source"`
			} `xml:"devices>disk"`
			Interfaces []struct {
				MAC struct {
					Address string `xml:"address,attr"`
				} `xml:"mac"`
				Source struct {
					Network string `xml:"network,attr"`
					Bridge  string `xml:"bridge,attr"`
					Dev     string `xml:"dev,attr"`
				} `xml:"source"`
			} `xml:"devices>interface"`
		}
		if xml.Unmarshal([]byte(text), &guest) != nil || guest.Name == "" {
			return fmt.Errorf("invalid project peer inventory")
		}
		own := strings.HasPrefix(guest.Name, "p-"+p.Policy.ID+"--")
		attachment := p.Attachments
		if p.VMAttachments != nil {
			attachment = p.VMAttachments[guest.Name]
			if port := extra[guest.Name]; port != nil {
				if !own || guest.UUID != port.uuid {
					return fmt.Errorf("VM bridge port guest UUID differs")
				}
				port.seen = true
				attachment = port.view
			}
			for _, iface := range guest.Interfaces {
				if reserved := reservedMAC[strings.ToLower(iface.MAC.Address)]; reserved != "" && reserved != guest.Name {
					return fmt.Errorf("reserved attachment MAC already referenced by another guest")
				}
			}
		}
		if p.BridgePort != nil {
			b := p.BridgePort
			if own && guest.Name == b.VMName && guest.UUID != b.UUID {
				return fmt.Errorf("bridge port guest UUID differs")
			}
			if own && guest.Name == b.VMName && guest.UUID == b.UUID {
				bridgeTargetSeen = true
			}
			for _, iface := range guest.Interfaces {
				for _, port := range b.Attachment().Ports {
					if strings.EqualFold(iface.MAC.Address, port.MAC) && !(own && guest.Name == b.VMName && bridgePortHash != "") {
						return fmt.Errorf("reserved bridge port MAC already referenced")
					}
				}
			}
			if own && guest.Name == b.VMName && bridgePortHash != "" {
				attachment, err = p.activeBridgeView()
				if err != nil {
					return err
				}
			}
		}
		if attachment != nil && own && guest.Name == attachment.VMName {
			primary, err := attachment.PrimaryXML(guest.Name, text, guest.ID > 0)
			if err != nil {
				return err
			}
			guest.Interfaces, guest.Disks = nil, nil
			if err := xml.Unmarshal([]byte(primary), &guest); err != nil {
				return fmt.Errorf("attached project primary XML invalid")
			}
		} else if p.Attachments != nil {
			for _, iface := range guest.Interfaces {
				for _, port := range p.Attachments.Ports {
					if strings.EqualFold(iface.MAC.Address, port.MAC) {
						return fmt.Errorf("reserved attachment MAC already referenced by foreign guest")
					}
				}
			}
		}
		if own {
			if len(guest.Interfaces) != 1 || len(guest.Disks) == 0 {
				return fmt.Errorf("project peer shape changed")
			}
			for _, iface := range guest.Interfaces {
				if reservedMAC[strings.ToLower(iface.MAC.Address)] != "" {
					return fmt.Errorf("project primary MAC already reserved for an attachment")
				}
				src := iface.Source
				legacy := src.Network == p.Policy.Network && (src.Bridge == "" || src.Bridge == spec.Bridge.Name)
				managedSubnet := !legacy && p.SubnetPeerCheck != nil && p.SubnetPeerCheck(guest.Name, guest.UUID, src.Network, src.Bridge, iface.MAC.Address) == nil
				if src.Dev != "" || (!legacy && !managedSubnet) {
					return fmt.Errorf("project VM references a foreign network")
				}
			}
			for _, disk := range guest.Disks {
				file := disk.Source.File
				root := filepath.Join(p.Policy.StorageRoot, guest.Name)
				rel, err := filepath.Rel(root, file)
				if file == "" || disk.Source.Dev != "" || !filepath.IsAbs(file) || filepath.Clean(file) != file || err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
					return fmt.Errorf("project peer references foreign/unknown storage authority")
				}
			}
		} else if p.Policy.NetworkMode == "shared_lan" {
			for _, iface := range guest.Interfaces {
				for _, mac := range p.Policy.LANAddresses {
					if strings.EqualFold(iface.MAC.Address, mac) {
						return fmt.Errorf("reserved LAN MAC already referenced by foreign guest")
					}
				}
			}
		} else if p.Policy.NetworkMode != "shared_lan" {
			for _, iface := range guest.Interfaces {
				src := iface.Source
				if src.Network == p.Policy.Network || src.Bridge == spec.Bridge.Name || src.Dev == spec.Bridge.Name {
					return fmt.Errorf("project network has foreign persistent/runtime interface references")
				}
			}
		}

	}
	for _, port := range extra {
		if !port.seen {
			return fmt.Errorf("VM bridge port guest absent from peer inventory")
		}
	}
	if p.BridgePort != nil && !bridgeTargetSeen {
		return fmt.Errorf("bridge port guest absent from peer inventory")
	}
	return nil
}

func projectBroadcast(prefix netip.Prefix, ip netip.Addr) bool {
	raw := prefix.Addr().As4()
	candidate := ip.As4()
	broadcast := binary.BigEndian.Uint32(raw[:]) | (^uint32(0) >> prefix.Bits())
	return binary.BigEndian.Uint32(candidate[:]) == broadcast
}

func projectHostMode(host string) string {
	if host == "lab-fake" {
		return "fake_not_network_isolation_evidence"
	}
	return "configured_native_pinned_network"
}

func projectRefusalCode(payload map[string]any) string {
	if e, ok := payload["error"].(map[string]any); ok {
		if c, ok := e["code"].(string); ok {
			switch c {
			case "usage", "policy_deny", "not_found", "conflict", "occ_conflict", "unknown_state", "data_protected", "foreign_resource", "ownership_failed", "storage_full", "internal_error":
				return c
			}
		}
	}
	return "unavailable"
}

// Immutable project creation attributes for import/readback. Only selected
// public inputs are exposed; never payload, original client token or host paths.
func (s *Server) projectCreateMetadata(payload map[string]any, id string) error {
	vm, ok := payload["vm"].(map[string]any)
	if !ok {
		return fmt.Errorf("VM projection unavailable")
	}
	ops, _, err := s.API.Ex.Store.ListOperations(id, "succeeded", "create", "", 1)
	if err != nil || len(ops) != 1 {
		return fmt.Errorf("original managed create unavailable")
	}
	var body map[string]any
	if json.Unmarshal([]byte(ops[0].Payload), &body) != nil {
		return fmt.Errorf("original managed create invalid")
	}
	for _, key := range []string{"data_disk_gb", "ssh_authorized_keys", "start_stopped"} {
		if v, ok := body[key]; ok {
			vm[key] = v
		}
	}
	if _, hasDATA := body["data_disk_gb"]; hasDATA {
		size, err := s.API.Ex.Store.ProjectDataDiskGB(id)
		if err != nil {
			return err
		}
		vm["current_data_disk_gb"] = size
	}
	vm["managed_create_contract"] = "v2-stopped"
	return nil
}

func (s *Server) projectSSH(write bool, body map[string]any) (int, map[string]any) {
	e := s.API.Ex
	if write {
		version, ok := body["expected_version"].(float64)
		rows, valid := body["keys"].([]any)
		if !ok || !valid || version < 0 || float64(int(version)) != version || len(body) != 3 || body["authority"] != e.SSHAccess.Authority || len(rows) > 16 {
			return 400, errProject("usage", "invalid SSH project or version")
		}
		keys := []string{}
		for _, row := range rows {
			key, ok := row.(string)
			if !ok {
				return 400, errProject("usage", "invalid public key")
			}
			keys = append(keys, key)
		}
		if err := e.ChangeProjectSSH(int(version), keys); err != nil {
			return 409, errProject("conflict", "check project SSH owner profile and version")
		}
	} else if len(body) > 0 {
		return 400, errProject("usage", "unexpected body")
	}
	out, err := e.ProjectSSHStatus()
	if err != nil {
		return 503, errProject("unavailable", "project SSH state unavailable")
	}
	return 200, out
}

func (s *Server) projectGuestHostKey(id string) (int, map[string]any) {
	vm, err := s.API.Ex.Store.GetVM(id)
	if err != nil {
		return mapErr(err)
	}
	if vm.State != domain.VmActive || s.ConsoleBackend == nil || vm.LibvirtUUID == "" {
		return 409, errProject("conflict", "active managed guest required")
	}
	for _, g := range vm.Generations {
		if !g.Active || g.GenerationID != vm.ActiveGenerationID ||
			!slices.Contains(s.Project.PreinstalledQGA, strings.TrimPrefix(g.ImageDigest, "sha256:")) {
			continue
		}
		tail, err := s.ConsoleBackend.SerialOutput(vm)
		if err != nil {
			break
		}
		key, ok := provisioner.SeedHostKey(provisioner.Spec{Name: vm.Name, GenerationID: g.GenerationID, ConfigHash: g.ConfigHash}, tail)
		now, err := s.API.Ex.Store.GetVM(id)
		if !ok || err != nil || now.State != domain.VmActive || now.Version != vm.Version ||
			now.LibvirtUUID != vm.LibvirtUUID || now.ActiveGenerationID != g.GenerationID {
			break
		}
		return 200, map[string]any{"vm_id": id, "libvirt_uuid": vm.LibvirtUUID, "version": vm.Version,
			"generation_id": g.GenerationID, "host_key": key}
	}
	return 409, errProject("conflict", "verified guest host key not available")
}

// vmReadiness probes the same owner guards as creation without reserving
// resources or exposing host paths. The actual write rechecks admission.
func (p *ProjectProfile) vmReadiness(image, size string) (int, map[string]any) {
	disk, err := strconv.Atoi(size)
	if err != nil || disk <= 0 || strconv.Itoa(disk) != size || int64(disk) > p.Policy.MaxDisk ||
		!slices.Contains(p.PreinstalledQGA, image) {
		return 400, errProject("usage", "require admitted offline image and disk size")
	}
	host := p.HostCheck != nil && p.HostCheck() == nil
	out := map[string]any{"contract": "v1", "host": host, "network": false, "overlay": false,
		"available_memory_mb": int64(0), "available_disk_gb": int64(0), "logical_cpus": int64(0)}
	if !host {
		return 200, out
	}
	out["network"] = p.NetworkCheck != nil && p.NetworkCheck() == nil
	out["overlay"] = p.CreateCheck != nil && p.CreateCheck(image, disk) == nil
	out["logical_cpus"] = min(int64(runtime.NumCPU()), p.Policy.MaxCPU)
	var space syscall.Statfs_t
	if syscall.Statfs(p.Policy.StorageRoot, &space) == nil && space.Bsize > 0 && space.Bavail <= space.Blocks {
		out["available_disk_gb"] = min(int64(space.Bavail*uint64(space.Bsize)>>30), p.Policy.MaxDisk)
	}
	if info, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(info), "\n") {
			f := strings.Fields(line)
			if len(f) == 3 && f[0] == "MemAvailable:" && f[2] == "kB" {
				if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil && kb > 0 {
					out["available_memory_mb"] = min(kb/1024, p.Policy.MaxMemory)
				}
				break
			}
		}
	}
	return 200, out
}
