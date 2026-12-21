package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// ProjectPolicy is an opt-in, immutable journal authority. Limits count retained
// create admissions, including post-dispatch failed/unknown intents: no implicit reclamation
// of storage or quota after an uncertain host outcome or quarantine.
type ProjectPolicy struct {
	ID               string                       `json:"project_id"`
	StorageRoot      string                       `json:"storage_root"`
	Network          string                       `json:"network_name"`
	NetworkMode      string                       `json:"network_mode,omitempty"`
	LANAddresses     map[string]string            `json:"lan_addresses,omitempty"`
	HostUUID         string                       `json:"host_uuid"`
	NetworkUUID      string                       `json:"network_uuid"`
	NetworkXMLSHA256 string                       `json:"network_xml_sha256"`
	CIDR             string                       `json:"cidr"`
	Gateway          string                       `json:"gateway"`
	MaxVMs           int64                        `json:"max_vm_slots"`
	MaxCPU           int64                        `json:"max_vcpus"`
	MaxMemory        int64                        `json:"max_memory_mb"`
	MaxDisk          int64                        `json:"max_disk_gb"`
	SecondaryData    *domain.ProjectSecondaryData `json:"secondary_data,omitempty"`
}

const projectSchemaVersion = 5

var projectID = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)

func (p ProjectPolicy) Validate(path string) error {
	if !projectID.MatchString(p.ID) || len(p.ID) > 32 || p.Network == "" || p.MaxVMs < 1 || p.MaxVMs > 100000 || p.MaxCPU < 1 || p.MaxCPU > 1<<20 || p.MaxMemory < 1 || p.MaxMemory > 1<<40 || p.MaxDisk < 1 || p.MaxDisk > 1<<40 {
		return sgError(domain.CodeUsage, "invalid project authority/limits")
	}
	if p.SecondaryData != nil && (!p.SecondaryData.Valid() ||
		!strings.HasPrefix(p.SecondaryData.VMName, "p-"+p.ID+"--") ||
		int64(p.SecondaryData.SizeGB) > p.MaxDisk) {
		return sgError(domain.CodeUsage, "invalid project secondary DATA authority")
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(p.NetworkXMLSHA256) || !regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`).MatchString(p.NetworkUUID) || (p.HostUUID != "lab-fake" && !regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`).MatchString(p.HostUUID)) {
		return sgError(domain.CodeUsage, "exact project host/network authority pins required")
	}
	if !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,62}$`).MatchString(p.Network) {
		return sgError(domain.CodeUsage, "invalid project network name")
	}
	if p.NetworkMode != "" && p.NetworkMode != "shared_lan" {
		return sgError(domain.CodeUsage, "unsupported project network mode")
	}
	prefix, err := netip.ParsePrefix(p.CIDR)
	gateway, gerr := netip.ParseAddr(p.Gateway)
	if err != nil || gerr != nil || !prefix.Addr().Is4() || !gateway.Is4() || !prefix.Addr().IsPrivate() || prefix != prefix.Masked() || prefix.Bits() < 16 || prefix.Bits() > 30 || !prefix.Contains(gateway) || gateway == prefix.Addr() {
		return sgError(domain.CodeUsage, "invalid project private IPv4 authority")
	}
	address := prefix.Addr().As4()
	gw := gateway.As4()
	if binary.BigEndian.Uint32(gw[:]) == binary.BigEndian.Uint32(address[:])|(^uint32(0)>>prefix.Bits()) {
		return sgError(domain.CodeUsage, "project gateway cannot be broadcast")
	}
	if p.NetworkMode == "shared_lan" {
		if len(p.LANAddresses) == 0 || len(p.LANAddresses) > 256 {
			return sgError(domain.CodeUsage, "shared LAN requires bounded operator-reserved IPs")
		}
		seen := map[string]bool{}
		for raw, mac := range p.LANAddresses {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !ip.Is4() || ip.String() != raw || !prefix.Contains(ip) || ip == gateway || ip == prefix.Addr() || seen[mac] {
				return sgError(domain.CodeUsage, "invalid or duplicate reserved LAN IP")
			}
			bits := ip.As4()
			if binary.BigEndian.Uint32(bits[:]) == binary.BigEndian.Uint32(address[:])|(^uint32(0)>>prefix.Bits()) {
				return sgError(domain.CodeUsage, "reserved LAN IP is broadcast")
			}
			hw, err := net.ParseMAC(mac)
			if err != nil || len(hw) != 6 || hw.String() != mac || hw[0]&1 != 0 {
				return sgError(domain.CodeUsage, "invalid reserved LAN MAC")
			}
			seen[mac] = true
		}
	} else if len(p.LANAddresses) != 0 {
		return sgError(domain.CodeUsage, "reserved LAN IPs require explicit shared LAN mode")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return sgError(domain.CodeUsage, "project journal path must be absolute and canonical")
	}
	if !filepath.IsAbs(p.StorageRoot) || filepath.Clean(p.StorageRoot) != p.StorageRoot || p.StorageRoot == "/" || filepath.Base(p.StorageRoot) != p.ID {
		return sgError(domain.CodeUsage, "project storage root must be absolute and canonical")
	}
	rel, err := filepath.Rel(p.StorageRoot, path)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || len(rel) > 3 && rel[:3] == "../" {
		return sgError(domain.CodeOwnership, "project journal is outside its storage root")
	}
	return nil
}
func OpenProject(path string, p ProjectPolicy) (*Store, error) {
	if err := p.ValidateJournal(path); err != nil {
		return nil, err
	}
	return open(path, &p)
}
func (s *Store) projectPopulationPreflight() error {
	if s.project == nil {
		return nil
	}
	var meta int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_meta'`).Scan(&meta); err != nil {
		return err
	}
	if meta == 1 {
		var raw string
		if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&raw); err == nil {
			version, err := parseSchemaVersion(raw)
			if err == nil && (version == projectTLSProfileSchemaVersion || isHostShutdownSchema(version) || version == projectPortRecoverySchemaVersion) {
				version, err = s.schemaUnderProjectTLSLocked(version)
				if err != nil {
					return err
				}
				if !isProjectSchema(version) {
					return sgError(domain.CodeOwnership, "fenced staff journal cannot become a tenant project")
				}
			}
			if err == nil && isProjectSchema(version) {
				return nil
			}
		}
	}
	for _, table := range []string{"vms", "operations"} {
		var exists int
		if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			continue
		}
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return sgError(domain.CodeOwnership, "populated staff journal cannot become a tenant project")
		}
	}
	return nil
}

func (s *Store) projectPreflight(found int) error {
	var raw string
	err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='project_policy'`).Scan(&raw)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	var history int
	if e := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='project_actor_audit'`).Scan(&history); e != nil {
		return e
	}
	if !isProjectSchema(found) {
		if err == nil || history != 0 {
			return sgError(domain.CodeUnknownState, "project authority/schema mismatch")
		}
		return nil
	}
	if s.project == nil {
		return nil
	}
	if err != nil || history != 1 {
		return sgError(domain.CodeOwnership, "project journal requires its exact project profile")
	}
	expected, _ := json.Marshal(s.project)
	if raw != string(expected) {
		return sgError(domain.CodeOwnership, "project authority/limits changed; refuse implicit reassignment")
	}
	return nil
}
func (s *Store) bindProject() error {
	if s.project == nil {
		return nil
	}
	var version string
	if err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&version); err != nil {
		return err
	}
	found, err := parseSchemaVersion(version)
	if err != nil {
		return err
	}
	found, err = s.schemaUnderProjectTLSLocked(found)
	if err != nil {
		return err
	}
	if isProjectSchema(found) {
		return nil
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	var count int
	if err := s.db.QueryRow(`SELECT (SELECT count(*) FROM vms)+(SELECT count(*) FROM operations)`).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return sgError(domain.CodeOwnership, "cannot adopt a populated staff journal as a tenant project")
	}
	raw, _ := json.Marshal(s.project)
	if _, err := s.db.Exec(`INSERT INTO schema_meta(key,value) VALUES('project_policy',?)`, string(raw)); err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE schema_meta SET value='5' WHERE key='schema_version'`); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE TABLE project_actor_audit (request_id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL, started_at REAL NOT NULL, finished_at REAL, http_status INTEGER, operation_id TEXT)`); err != nil {
		return err
	}
	_, err = s.db.Exec(`COMMIT`)
	return err
}

type ProjectUsage struct {
	DiskLimit int64 `json:"-"`
	VMs       int64 `json:"reserved_vm_slots"`
	CPU       int64 `json:"reserved_vcpus"`
	Memory    int64 `json:"reserved_memory_mb"`
	Disk      int64 `json:"reserved_disk_gb"`
}

func (s *Store) projectUsageLocked() (ProjectUsage, error) {
	var usage ProjectUsage
	if s.project == nil {
		return usage, sgError(domain.CodePolicyDeny, "project quota unavailable")
	}
	limit, err := s.projectDiskLimitLocked()
	if err != nil {
		return usage, err
	}
	usage.DiskLimit = limit
	rows, err := s.db.Query(`SELECT c.payload,
		COALESCE(json_extract(v.payload, '$.retain_data_retirement'), 0), COALESCE(v.state, ''),
		COALESCE(f.op_type, ''), COALESCE((SELECT SUM(json_extract(g.payload,'$.size_gb')-json_extract(g.payload,'$.from_gb'))
			FROM operations g WHERE g.vm_id=c.vm_id AND g.op_type='grow-disk' AND g.status IN ('running','blocked','succeeded') AND json_extract(g.payload,'$.data') IS NULL),0),
		COALESCE((SELECT SUM(json_extract(g.payload,'$.size_gb')-json_extract(g.payload,'$.from_gb'))
			FROM operations g WHERE g.vm_id=c.vm_id AND g.op_type='grow-disk'
			AND g.status IN ('running','blocked','succeeded') AND json_extract(g.payload,'$.data')=1),0) -
		COALESCE((SELECT SUM(json_extract(g.payload,'$.released_gib')) FROM operations g
			WHERE g.vm_id=c.vm_id AND g.status='succeeded' AND
            (g.op_type='project_ssd_data_erase' OR (g.op_type='collect_retired_data' AND json_extract(g.payload,'$.volume.volume_id')='data-1'))),0)
		FROM operations c LEFT JOIN vms v ON v.vm_id=c.vm_id
		LEFT JOIN operations f ON f.operation_id=v.fencing_op_id
		WHERE c.op_type='create' AND NOT(c.status='failed' AND c.stage='project_create_rejected_before_host' AND c.vm_id IS NULL)`)
	if err != nil {
		return usage, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw, state, fenceType string
		var retired bool
		var growth, dataGrowth int64
		if err = rows.Scan(&raw, &retired, &state, &fenceType, &growth, &dataGrowth); err != nil {
			return usage, err
		}
		var spec struct {
			CPU    int64 `json:"vcpus"`
			Memory int64 `json:"memory_mb"`
			Disk   int64 `json:"disk_gb"`
			Data   int64 `json:"data_disk_gb"`
		}
		if json.Unmarshal([]byte(raw), &spec) != nil || spec.CPU < 1 || spec.Memory < 1 || spec.Disk < 1 || spec.Data < 0 {
			return usage, sgError(domain.CodeUnknownState, "unreadable project quota reservation")
		}
		spec.Disk += growth
		spec.Data += dataGrowth
		if spec.Data < 0 {
			return usage, sgError(domain.CodeUnknownState, "retired DATA exceeds the original reservation")
		}
		chargeCompute := true
		if retired {
			switch domain.VmState(state) {
			case domain.VmQuarantined:
				// A restore reserves compute when claiming the VM, before any host action.
				chargeCompute = fenceType == string(domain.OpRestore)
			case domain.VmDestroyed:
				chargeCompute = false
				spec.Disk = 0 // OS removal committed; DATA remains charged to its create intent.
			default:
				return usage, sgError(domain.CodeUnknownState, "invalid retired project VM state")
			}
		}
		if !chargeCompute {
			spec.CPU, spec.Memory = 0, 0
		}
		if s.project == nil || spec.CPU > s.project.MaxCPU-usage.CPU || spec.Memory > s.project.MaxMemory-usage.Memory || spec.Disk > usage.DiskLimit-usage.Disk || spec.Data > usage.DiskLimit-usage.Disk-spec.Disk {
			return usage, sgError(domain.CodeUnknownState, "project reservation exceeds authority")
		}
		if chargeCompute {
			usage.VMs++
		}
		usage.CPU += spec.CPU
		usage.Memory += spec.Memory
		usage.Disk += spec.Disk + spec.Data
	}
	if err := rows.Err(); err != nil {
		return usage, err
	}
	if err := rows.Close(); err != nil {
		return usage, err
	}
	var extra int64
	if err := s.db.QueryRow(`SELECT COALESCE(SUM(json_extract(payload,'$.size_gb')),0)
FROM operations WHERE op_type='volume' AND json_extract(payload,'$.action')=?
AND status IN ('pending','running','blocked','succeeded')
AND NOT EXISTS (SELECT 1 FROM operations gc WHERE gc.vm_id=operations.vm_id AND gc.op_type='collect_retired_data'
AND gc.status='succeeded' AND json_extract(gc.payload,'$.volume.volume_id')=?)`, domain.SecondaryDataCreate, domain.SecondaryDataID).Scan(&extra); err != nil {
		return usage, err
	}
	if extra < 0 || extra > usage.DiskLimit-usage.Disk {
		return usage, sgError(domain.CodeUnknownState, "secondary DATA reservation exceeds authority")
	}
	usage.Disk += extra
	return usage, nil
}
func (s *Store) admitProjectCreateLocked(raw, token string) (*ProjectSubnetLease, error) {
	usage, err := s.projectUsageLocked()
	if err != nil {
		return nil, err
	}
	var spec struct {
		Name     string   `json:"name"`
		IP       string   `json:"ip"`
		MAC      string   `json:"mac"`
		CPU      int64    `json:"vcpus"`
		Memory   int64    `json:"memory_mb"`
		Disk     int64    `json:"disk_gb"`
		Data     int64    `json:"data_disk_gb"`
		Network  string   `json:"network_name"`
		Keys     []string `json:"ssh_authorized_keys"`
		SubnetID string   `json:"subnet_id"`
		Gateway  string   `json:"gateway"`
		Stopped  bool     `json:"start_stopped"`
	}
	if json.Unmarshal([]byte(raw), &spec) != nil || spec.Keys == nil || spec.CPU < 1 || spec.Memory < 1 || spec.Disk < 1 || spec.Data < 0 {
		return nil, sgError(domain.CodeUsage, "project create requires bounded managed provisioning")
	}
	if len(spec.Keys) == 0 {
		policy, err := s.projectSSHLocked()
		if err != nil || len(policy.Keys) == 0 {
			return nil, sgError(domain.CodeUsage, "project SSH seed unavailable")
		}
	}
	prefix := "p-" + s.project.ID + "--"
	if !strings.HasPrefix(spec.Name, prefix) {
		return nil, sgError(domain.CodeOwnership, "project resource namespace is not bound")
	}
	if spec.SubnetID == "" {
		if spec.Network != s.project.Network || spec.IP == "" {
			return nil, sgError(domain.CodeOwnership, "project resource network is not bound")
		}
		if s.project.NetworkMode == "shared_lan" && (s.project.LANAddresses[spec.IP] == "" || s.project.LANAddresses[spec.IP] != spec.MAC) {
			return nil, sgError(domain.CodeOwnership, "IP/MAC outside operator-reserved LAN addresses")
		}
	} else if spec.IP != "" || spec.MAC != "" || spec.Network != "" || spec.Gateway != "" || !spec.Stopped {
		return nil, sgError(domain.CodeUsage, "subnet create requires a stopped VM and server-selected network identity")
	}
	var conflict int
	if err := s.db.QueryRow(`SELECT count(*) FROM operations WHERE op_type='create' AND NOT(status='failed' AND stage='project_create_rejected_before_host' AND vm_id IS NULL) AND (json_extract(payload,'$.name')=? OR (?<>'' AND json_extract(payload,'$.ip')=?))`, spec.Name, spec.IP, spec.IP).Scan(&conflict); err != nil {
		return nil, err
	}
	if conflict != 0 {
		return nil, sgError(domain.CodeConflict, "retained project name/IP already reserved by another intent")
	}

	p := s.project
	if usage.VMs >= p.MaxVMs || spec.CPU > p.MaxCPU-usage.CPU || spec.Memory > p.MaxMemory-usage.Memory || spec.Disk > usage.DiskLimit-usage.Disk || spec.Data > usage.DiskLimit-usage.Disk-spec.Disk {
		return nil, sgError(domain.CodePolicyDeny, "project retained quota exhausted")
	}
	if spec.SubnetID == "" {
		return nil, nil
	}
	lease, err := s.reserveProjectSubnetLocked(spec.SubnetID, spec.Name, token)
	if err != nil {
		return nil, err
	}
	return &lease, nil
}
func (s *Store) ProjectUsage() (ProjectUsage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.projectUsageLocked()
}
func (s *Store) BeginProjectAudit(actor, role, action string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil {
		return 0, fmt.Errorf("not a project journal")
	}
	result, err := s.db.Exec(`INSERT INTO project_actor_audit(actor,role,action,started_at) VALUES(?,?,?,?)`, actor, role, action, float64(time.Now().UnixNano())/1e9)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}
func (s *Store) FinishProjectAudit(id int64, status int, operation string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := s.db.Exec(`UPDATE project_actor_audit SET finished_at=?,http_status=?,operation_id=? WHERE request_id=? AND finished_at IS NULL`, float64(time.Now().UnixNano())/1e9, status, operation, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("audit completion identity mismatch")
	}
	return nil
}
func (s *Store) ProjectAudit() (out []map[string]any, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT request_id,actor,role,action,started_at,finished_at,http_status,coalesce(operation_id,'') FROM project_actor_audit ORDER BY request_id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out = []map[string]any{}
	for rows.Next() {
		var id int64
		var actor, role, action, op string
		var start float64
		var finish any
		var status any
		if err = rows.Scan(&id, &actor, &role, &action, &start, &finish, &status, &op); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"request_id": id, "actor": actor, "role": role, "action": action, "started_at": start, "finished_at": finish, "http_status": status, "operation_id": op})
	}
	return out, rows.Err()
}

func projectTokenActor(token, authority string) (string, error) {
	parts := strings.Split(token, ":")
	if len(parts) != 4 || parts[0] != "u01" || parts[1] != authority || !regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`).MatchString(parts[2]) || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(parts[3]) {
		return "", sgError(domain.CodeOwnership, "project intent requires server-bound actor identity")
	}
	return parts[2], nil
}

// Authority is a stable identity binding, not a secret and not a mutable quota.
func (p ProjectPolicy) Authority() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("clavirt-project-v1\x00"+p.ID+"\x00"+p.StorageRoot+"\x00"+p.HostUUID+"\x00"+p.NetworkUUID)))
}
func (p ProjectPolicy) JournalPath() string {
	return filepath.Join(p.StorageRoot, "private", "project.db")
}
func (p ProjectPolicy) ValidateJournal(path string) error {
	if err := p.Validate(path); err != nil {
		return err
	}
	if path != p.JournalPath() {
		return sgError(domain.CodeOwnership, "project requires its canonical journal and single-writer lock")
	}
	dir := filepath.Dir(path)
	st, err := os.Lstat(dir)
	real, rerr := filepath.EvalSymlinks(dir)
	if err != nil || rerr != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || real != dir {
		return sgError(domain.CodeOwnership, "project control directory must be private, owned and canonical")
	}
	return nil
}

func (s *Store) ProjectScoped() bool { return s.project != nil }

func (s *Store) ProjectHostUUID() string {
	if s.project == nil {
		return ""
	}
	return s.project.HostUUID
}

// ProjectIPv4PrefixBits returns the immutable project network prefix, or zero for staff.
func (s *Store) ProjectIPv4PrefixBits() int {
	if s.project == nil {
		return 0
	}
	prefix, _ := netip.ParsePrefix(s.project.CIDR)
	return prefix.Bits()
}

// GuestHostname derives the Linux hostname from the exact journal authority.
func (s *Store) GuestHostname(name string) string {
	if s.project == nil {
		return name
	}
	return strings.TrimPrefix(name, "p-"+s.project.ID+"--")
}
