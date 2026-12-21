package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/glebvmx/clavirt/internal/domain"
)

func projectFixture(t *testing.T) (string, ProjectPolicy) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "alpha")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "private"), 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "private", "project.db"), ProjectPolicy{ID: "alpha", StorageRoot: root, Network: "alpha-private", HostUUID: "lab-fake", NetworkUUID: "11111111-2222-4333-8444-555555555555", NetworkXMLSHA256: strings.Repeat("0", 64), CIDR: "10.60.1.0/24", Gateway: "10.60.1.1", MaxVMs: 1, MaxCPU: 2, MaxMemory: 1024, MaxDisk: 20}
}
func projectPayload(name string) string {
	b, _ := json.Marshal(map[string]any{"name": "p-alpha--" + name, "ip": "10.60.1." + name, "network_name": "alpha-private", "vcpus": 1, "memory_mb": 512, "disk_gb": 10, "data_disk_gb": 1, "ssh_authorized_keys": []string{"public-key-fixture"}})
	return string(b)
}
func boundToken(p ProjectPolicy, raw string) string {
	return fmt.Sprintf("u01:%s:owner:%x", p.Authority(), sha256.Sum256([]byte(raw)))
}
func TestU01ProjectQuotaTwoConnectionsRaceAndReplay(t *testing.T) {
	path, p := projectFixture(t)
	a, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var admitted atomic.Int32
	var winnerMu sync.Mutex
	var winner domain.Operation
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			target := a
			if i%2 == 1 {
				target = b
			}
			op, _, err := target.CreateOperation(domain.OpCreate, "", "create", boundToken(p, fmt.Sprint(i)), projectPayload(fmt.Sprint(i)), nil)
			if err == nil {
				admitted.Add(1)
				winnerMu.Lock()
				winner = op
				winnerMu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if admitted.Load() != 1 {
		t.Fatal("quota race admitted", admitted.Load())
	}
	replay, reused, err := b.CreateOperation(domain.OpCreate, "", "create", winner.ClientToken, winner.Payload, nil)
	if err != nil || !reused || replay.OperationID != winner.OperationID {
		t.Fatal("original intent replay lost reservation", err)
	}
	usage, err := a.ProjectUsage()
	if err != nil || usage.VMs != 1 || usage.CPU != 1 || usage.Memory != 512 || usage.Disk != 11 {
		t.Fatal(usage, err)
	}
	var actor string
	if err = a.db.QueryRow(`SELECT json_extract(payload,'$.actor') FROM operation_audit WHERE operation_id=? AND event='project_admission'`, winner.OperationID).Scan(&actor); err != nil || actor != "owner" {
		t.Fatal("actor admission was not atomic", actor, err)
	}
	a.Close()
	a, err = OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	usage, err = a.ProjectUsage()
	if err != nil || usage.VMs != 1 {
		t.Fatal("quota vanished after reopen", usage, err)
	}
}
func TestU01ProjectAuthorityRefusesBeforeDDLAndCannotAdoptStaff(t *testing.T) {
	path, p := projectFixture(t)
	s, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	raw, _ := os.ReadFile(path)
	for _, change := range []func(*ProjectPolicy){func(p *ProjectPolicy) { p.ID = "beta" }, func(p *ProjectPolicy) { p.Network = "other" }, func(p *ProjectPolicy) { p.MaxVMs++ }} {
		other := p
		change(&other)
		if bad, err := OpenProject(path, other); err == nil {
			bad.Close()
			t.Fatal("foreign/changed authority admitted")
		}
		after, _ := os.ReadFile(path)
		if string(after) != string(raw) {
			t.Fatal("refused open mutated journal")
		}
	}
	if bad, err := Open(path); err == nil {
		bad.Close()
		t.Fatal("staff opener bypassed project profile")
	}
	after, _ := os.ReadFile(path)
	if string(raw) != string(after) {
		t.Fatal("ordinary open changed project DB")
	}
	legacy, staffPolicy := projectFixture(t)
	staff, err := Open(legacy)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = staff.CreateOperation(domain.OpCreate, "", "create", "staff-existing", "{}", nil)
	if err != nil {
		t.Fatal(err)
	}
	staff.Close()
	before, _ := os.ReadFile(legacy)
	if bad, err := OpenProject(legacy, staffPolicy); err == nil {
		bad.Close()
		t.Fatal("populated staff journal adopted")
	}
	after, _ = os.ReadFile(legacy)
	if string(before) != string(after) {
		t.Fatal("failed adoption mutated staff DB")
	}
}
func TestU01ProjectQuotaRollbackAndUnknownRetainsReservation(t *testing.T) {
	path, p := projectFixture(t)
	s, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.FailNextCommit = errors.New("injected known commit refusal")
	_, _, err = s.CreateOperation(domain.OpCreate, "", "create", boundToken(p, "first"), projectPayload("first"), nil)
	if err == nil {
		t.Fatal("injected commit accepted")
	}
	usage, err := s.ProjectUsage()
	if err != nil || usage.VMs != 0 {
		t.Fatal("failed transaction retained partial reservation", usage, err)
	}
	op, _, err := s.CreateOperation(domain.OpCreate, "", "create", boundToken(p, "first"), projectPayload("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.UpdateOperation(op.OperationID, domain.OpBlocked, "unknown", string(domain.CodeUnknownState), "private-host-error", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CreateOperation(domain.OpCreate, "", "create", boundToken(p, "second"), projectPayload("second"), nil); err == nil {
		t.Fatal("unknown host result released quota")
	}
	if _, _, err = s.CreateOperation(domain.OpStop, "foreign", "stop", "unbound-token", "{}", nil); err == nil {
		t.Fatal("project operation has no immutable actor binding")
	}
}
func TestU01ActorAuditPendingSurvivesReopen(t *testing.T) {
	path, p := projectFixture(t)
	s, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.BeginProjectAudit("viewer", "viewer", "read_inventory")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	audit, err := s.ProjectAudit()
	if err != nil || len(audit) != 1 || audit[0]["finished_at"] != nil {
		t.Fatal("pending audit disappeared", audit, err)
	}
	if err = s.FinishProjectAudit(id, 200, ""); err != nil {
		t.Fatal(err)
	}
	if err = s.FinishProjectAudit(id, 201, "other"); err == nil {
		t.Fatal("completed audit overwritten")
	}
}

func TestU01ProjectMissingSchemaMarkerDoesNotDowngradeAuthority(t *testing.T) {
	path, p := projectFixture(t)
	s, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`DROP TABLE schema_meta`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	before, _ := os.ReadFile(path)
	if bad, err := Open(path); err == nil {
		bad.Close()
		t.Fatal("missing marker silently restored staff authority")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("refusal changed corrupt project journal")
	}
}
func TestU01ProjectRetainedNameAndIPReserveBeforeHostDispatch(t *testing.T) {
	path, p := projectFixture(t)
	p.MaxVMs = 3
	p.MaxCPU = 8
	p.MaxMemory = 4096
	p.MaxDisk = 100
	s, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	body := projectPayload("one")
	if _, _, err = s.CreateOperation(domain.OpCreate, "", "create", boundToken(p, "first"), body, nil); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"name", "ip"} {
		var other map[string]any
		json.Unmarshal([]byte(projectPayload("two")), &other)
		var original map[string]any
		json.Unmarshal([]byte(body), &original)
		other[field] = original[field]
		raw, _ := json.Marshal(other)
		if _, _, err = s.CreateOperation(domain.OpCreate, "", "create", boundToken(p, "collision-"+field), string(raw), nil); err == nil {
			t.Fatal("retained identity can be dispatched twice", field)
		}
	}
	usage, err := s.ProjectUsage()
	if err != nil || usage.VMs != 1 {
		t.Fatal("refused collision consumed reservation", usage, err)
	}
}

func TestU01ProjectAuthorityProtocolVector(t *testing.T) {
	p := ProjectPolicy{ID: "demo", StorageRoot: "/srv/demo", HostUUID: "lab-fake", NetworkUUID: "11111111-2222-4333-8444-555555555555"}
	if p.Authority() != "05e11ee24b212f49b79d7d3225ce771da22d5818e50c1dda80d8ef7b085f7713" {
		t.Fatal("authority tuple protocol changed", p.Authority())
	}
}

func TestProjectTLSProfileFencesPreviouslyActivatedJournalOnReplay(t *testing.T) {
	path, p := projectFixture(t)
	s, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	suites := []string{"TLS_AES_128_GCM_SHA256"}
	if err := s.ActivateProjectTLSProfile(1, digest, "enforce", suites); err != nil {
		t.Fatal(err)
	}
	// Model the journal written before the schema fence was introduced.
	if _, err := s.db.Exec(`DELETE FROM schema_meta WHERE key=?`, projectTLSBaseSchemaKey); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE schema_meta SET value=? WHERE key='schema_version'`, projectSchemaVersion); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CheckProjectTLSProfile(0, "", "", nil); err == nil {
		t.Fatal("missing profile accepted")
	}
	s.FailNextCommit = errors.New("injected replay failure")
	if err := s.ActivateProjectTLSProfile(1, digest, "enforce", suites); err == nil {
		t.Fatal("replay ignored commit failure")
	}
	if version, err := ReadSchemaVersion(path); err != nil || version != projectSchemaVersion {
		t.Fatalf("rolled-back replay changed the schema version: %d, %v", version, err)
	}
	if err := s.ActivateProjectTLSProfile(1, digest, "enforce", suites); err != nil {
		t.Fatal(err)
	}
	if version, err := ReadSchemaVersion(path); err != nil || version != projectTLSProfileSchemaVersion {
		t.Fatalf("replay left the journal at the old schema version: %d, %v", version, err)
	}
	events, err := s.ListOperationAudit(ProjectTLSProfileAuditID)
	if err != nil || len(events) != 1 {
		t.Fatalf("replay changed activation history: %v, %v", events, err)
	}
}

func TestProjectSecondaryDATAReservesBothDisksAndRejectsDuplicate(t *testing.T) {
	path, p := projectFixture(t)
	p.SecondaryData = &domain.ProjectSecondaryData{
		VMID: "vm-1000000000000000001", VMName: "p-alpha--1",
		UUID: "aaaaaaaa-1111-4222-8333-111111111111", Dataset: "ssd/test/agent",
		PoolGUID: "123", DatasetGUID: "456", SizeGB: 9,
	}
	s, err := OpenProject(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.CreateOperation(domain.OpCreate, "", "create", boundToken(p, "vm"), projectPayload("1"), nil); err != nil {
		t.Fatal(err)
	}
	const payload = `{"action":"create-secondary","size_gb":9}`
	version := 1
	vmID := p.SecondaryData.VMID
	token := boundToken(p, "ssd")
	op, reused, err := s.CreateOperation(domain.OpVolume, vmID, "volume_admit", token, payload, &version)
	if err != nil || reused {
		t.Fatalf("initial admission: reused=%v err=%v", reused, err)
	}
	if _, _, err := s.CreateOperation(domain.OpVolume, vmID, "volume_admit", boundToken(p, "duplicate"), payload, &version); err == nil {
		t.Fatal("second SSD admission accepted")
	}
	replay, reused, err := s.CreateOperation(domain.OpVolume, vmID, "volume_admit", token, payload, &version)
	if err != nil || !reused || replay.OperationID != op.OperationID {
		t.Fatalf("original intent: replay=%+v reused=%v err=%v", replay, reused, err)
	}
	if _, err := s.UpdateOperation(op.OperationID, domain.OpBlocked, "fixture", "", "", ""); err != nil {
		t.Fatal(err)
	}
	usage, err := s.ProjectUsage()
	if err != nil || usage.Disk != 20 {
		t.Fatalf("blocked reservation disappeared: %+v, %v", usage, err)
	}
}
