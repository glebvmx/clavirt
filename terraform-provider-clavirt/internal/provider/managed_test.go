package provider

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestManagedCreateContractPayloadAndReadback(t *testing.T) {
	for _, keyCount := range []int{0, 1} {
		t.Run(fmt.Sprintf("%d individual keys", keyCount), func(t *testing.T) {
			testManagedCreate(t, keyCount)
		})
	}
}

func testManagedCreate(t *testing.T, keyCount int) {
	writes := 0
	verified := false
	projectSeed := false
	dataSize := 1
	fields := map[string]any{"name": "p-demo--one", "image_digest": "digest", "config_hash": "cfg", "intent_id": "managed-original", "ip": "10.60.1.20", "mac": "52:54:00:10:20:30", "vcpus": 1, "memory_mb": 512, "disk_gb": 10, "data_disk_gb": 1, "ssh_authorized_keys": []any{"ssh-ed25519 synthetic-fixture"}, "data_protected": true}
	seedKeys := fields["ssh_authorized_keys"].([]any)[:keyCount]
	fields["ssh_authorized_keys"] = seedKeys
	readback := make([]string, keyCount)
	for index, key := range seedKeys {
		readback[index] = key.(string)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/project":
			if !verified {
				reply(w, 200, map[string]any{})
				return
			}
			meta := map[string]any{"managed_create_contract": "v2-stopped"}
			if projectSeed {
				meta["project_ssh_seed_contract"] = "v1"
			}
			reply(w, 200, meta)
		case r.URL.Path == "/v1/operations/lookup":
			if writes == 0 {
				lookupReply(w, 404, operation{})
				return
			}
			lookupReply(w, 200, operation{ID: "op-managed", Kind: "create", VM: "vm-managed", Status: "succeeded"})
		case r.URL.Path == "/v1/vms" && r.Method == "GET":
			reply(w, 200, map[string]any{"vms": []any{}})
		case r.URL.Path == "/v1/vms" && r.Method == "POST":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if body["start_stopped"] != true || body["vcpus"] != float64(1) || body["data_protected"] != true || body["ip"] != "10.60.1.20" || len(body["ssh_authorized_keys"].([]any)) != keyCount {
				t.Error("managed fields lost", body)
			}
			writes++
			reply(w, 201, map[string]any{})
		case r.URL.Path == "/v1/vms/vm-managed":
			reply(w, 200, map[string]any{"vm": vm{ID: "vm-managed", Name: "p-demo--one", State: "stopped", Version: 1, Protected: true, IP: "10.60.1.20", MAC: "52:54:00:10:20:30", VCPUs: 1, MemoryMB: 512, DiskGB: 10, DataDiskGB: &dataSize, SSHKeys: readback, ManagedContract: "v2-stopped", ActiveGeneration: "gen1", Generations: []generation{{ID: "gen1", Image: "sha256:digest", Config: "cfg"}}}})
		default:
			t.Error("unexpected route", r.Method, r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer s.Close()
	a := clientFor(s)
	res := vmResource()
	d := schema.TestResourceDataRaw(t, res.Schema, fields)
	if !createVM(context.Background(), d, a).HasError() || writes != 0 {
		t.Fatal("missing capability allowed write")
	}
	verified = true
	if keyCount == 0 {
		if !createVM(context.Background(), d, a).HasError() || writes != 0 {
			t.Fatal("missing project seed capability allowed write")
		}
		projectSeed = true
	}
	if diags := createVM(context.Background(), d, a); diags.HasError() {
		t.Fatal(diags)
	}
	if writes != 1 || d.Id() != "vm-managed" || d.Get("image_digest") != "digest" || d.Get("vcpus") != 1 || d.Get("data_disk_gb") != 1 || len(d.Get("ssh_authorized_keys").([]any)) != keyCount {
		t.Fatal("managed identity/readback mismatch")
	}
	fields["ssh_authorized_keys"] = []any{"ssh-ed25519 bad\nkey"}
	if validateManagedFields(schema.TestResourceDataRaw(t, res.Schema, fields).Get) == nil {
		t.Fatal("control characters accepted")
	}
}
func TestDNSRequiresManagedCreate(t *testing.T) {
	res := vmResource()
	data := schema.TestResourceDataRaw(t, res.Schema, map[string]any{"dns_servers": []any{"1.1.1.1"}})
	if validateManagedFields(data.Get) == nil {
		t.Fatal("DNS without managed seed must fail before create")
	}
}
func TestCustomCATrustRetainsTLSVerification(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"ok":true}`)) }))
	defer s.Close()
	dir := t.TempDir()
	token, ca := filepath.Join(dir, "token"), filepath.Join(dir, "ca.pem")
	os.WriteFile(token, []byte("private-token"), 0600)
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600)
	p := Provider()
	d := schema.TestResourceDataRaw(t, p.Schema, map[string]any{"endpoint": s.URL, "token_file": token, "ca_file": ca})
	meta, diags := configure(context.Background(), d)
	if diags.HasError() {
		t.Fatal(diags)
	}
	a := meta.(*api)
	if status, _, err := a.client.Call(context.Background(), "GET", "/v1/project", nil); err != nil || status != 200 {
		t.Fatal("explicit CA not trusted", status, err)
	}
	os.WriteFile(ca, []byte("not a certificate"), 0600)
	if _, diags = configure(context.Background(), d); !diags.HasError() {
		t.Fatal("invalid CA accepted")
	}
}
