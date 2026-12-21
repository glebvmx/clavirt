package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebvmx/clavirt/internal/apiclient"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestProviderSchemaAndImportBinding(t *testing.T) {
	p := Provider()
	if e := p.InternalValidate(); e != nil {
		t.Fatal(e)
	}
	r := p.ResourcesMap["clavirt_vm"]
	d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{})
	d.SetId("e5e96522-b158-4855-a99a-4798b7b8df25")
	a := &api{client: &apiclient.Client{BaseURL: "http://127.0.0.1:8875"}}
	out, e := r.Importer.StateContext(context.Background(), d, a)
	if e != nil || len(out) != 1 || d.Get("intent_id") == "" || d.Get("api_endpoint") != a.client.BaseURL {
		t.Fatal(e)
	}
	a.client.BaseURL = "http://127.0.0.1:9999"
	if bound(d, a) == nil {
		t.Fatal("authority silently moved")
	}
	for _, bad := range []string{"../other", "vm/other", "", "https://host/vm"} {
		d.SetId(bad)
		if _, e = r.Importer.StateContext(context.Background(), d, a); e == nil {
			t.Fatal("invalid import ID accepted")
		}
	}
}
func TestCredentialAndEndpointBoundaries(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	secret := "PRIVATE_API_BEARER"
	os.WriteFile(tokenPath, []byte(secret+"\n"), 0600)
	p := Provider()
	for _, endpoint := range []string{"http://192.0.2.1", "https://user:SECRET@example.test", "https://example.test?secret=SECRET", "https://example.test/#SECRET", "file:///private"} {
		d := schema.TestResourceDataRaw(t, p.Schema, map[string]any{"endpoint": endpoint, "token_file": tokenPath})
		_, diags := configure(context.Background(), d)
		if !diags.HasError() {
			t.Fatal("unsafe endpoint accepted")
		}
		for _, d := range diags {
			if strings.Contains(d.Summary+d.Detail, "SECRET") {
				t.Fatal("credential URL leaked")
			}
		}
	}
	for _, tc := range []struct {
		name, raw string
		mode      os.FileMode
		link      bool
		valid     bool
	}{{"private", secret, 0600, false, true}, {"public", secret, 0644, false, false}, {"link", secret, 0600, true, false}, {"empty", "", 0600, false, false}, {"multiline", secret + "\nother", 0600, false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "token")
			os.WriteFile(path, []byte(tc.raw), 0600)
			os.Chmod(path, tc.mode)
			if tc.link {
				os.Symlink(path, path+"-link")
				path += "-link"
			}
			d := schema.TestResourceDataRaw(t, p.Schema, map[string]any{"endpoint": "http://127.0.0.1:8875", "token_file": path})
			_, diags := configure(context.Background(), d)
			if diags.HasError() == tc.valid {
				t.Fatal("credential boundary", diags)
			}
			for _, d := range diags {
				if strings.Contains(d.Summary+d.Detail, secret) {
					t.Fatal("bearer leaked")
				}
			}
		})
	}
}
func clientFor(s *httptest.Server) *api {
	return &api{client: &apiclient.Client{BaseURL: s.URL, HTTPClient: s.Client(), MaxResponseBytes: 4096}}
}
func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func lookupReply(w http.ResponseWriter, status int, op operation) {
	reply(w, status, map[string]any{"intent_lookup_contract": "v1", "operation": op})
}
func TestLostCreateReplyUsesSameJournalIntentWithoutSecondDispatch(t *testing.T) {
	var writes atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/operations/lookup":
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			if b["request"].(map[string]any)["client_token"] != "stable-intent" {
				t.Error("identity changed")
			}
			if writes.Load() == 0 {
				lookupReply(w, 404, operation{})
				return
			}
			lookupReply(w, 200, operation{ID: "op-1", Kind: "create", VM: "vm-1", Status: "succeeded"})
		case "/v1/vms":
			if r.Method == "GET" {
				reply(w, 200, map[string]any{"vms": []vm{}})
				return
			}
			writes.Add(1)
			c, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			c.Close() // Effect/journal committed, HTTP reply lost.
		default:
			t.Error("unexpected route", r.Method, r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer s.Close()
	a := clientFor(s)
	request := map[string]any{"name": "owned", "image_digest": "d", "config_hash": "c", "data_protected": true, "client_token": "stable-intent"}
	for i := 0; i < 2; i++ {
		op, e := a.execute(context.Background(), "create", "", request)
		if e != nil || op.VM != "vm-1" {
			t.Fatal(op, e)
		}
	}
	if writes.Load() != 1 {
		t.Fatal("lost reply duplicated create")
	}
}
func TestMissingContractForeignNameBlockedAndDeadlineNeverWrite(t *testing.T) {
	cases := []string{"old404", "foreign-name", "blocked", "deadline", "lookup-outage"}
	for _, mode := range cases {
		t.Run(mode, func(t *testing.T) {
			var writes atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/operations/lookup" {
					switch mode {
					case "old404":
						reply(w, 404, map[string]any{"error": "PRIVATE_UPSTREAM"})
					case "foreign-name":
						lookupReply(w, 404, operation{})
					case "blocked":
						lookupReply(w, 200, operation{ID: "op-original", Kind: "create", Status: "blocked"})
					case "deadline":
						lookupReply(w, 200, operation{ID: "op-original", Kind: "create", Status: "running"})
					case "lookup-outage":
						reply(w, 503, map[string]any{"intent_lookup_contract": "v1", "error": "PRIVATE_UPSTREAM"})
					}
					return
				}
				if r.Method == "GET" && r.URL.Path == "/v1/vms" {
					reply(w, 200, map[string]any{"vms": []vm{{ID: "vm-foreign", Name: "owned"}}})
					return
				}
				writes.Add(1)
				w.WriteHeader(500)
			}))
			defer s.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			_, e := clientFor(s).execute(ctx, "create", "", map[string]any{"name": "owned", "client_token": "stable"})
			if e == nil || writes.Load() != 0 || strings.Contains(e.Error(), "PRIVATE_UPSTREAM") {
				t.Fatal("unsafe retry/lookup/error", e, writes.Load())
			}
		})
	}
}
func TestUnobservableLostReplyIsNotAutomaticallyRedispatched(t *testing.T) {
	var writes atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/operations/lookup" {
			lookupReply(w, 404, operation{})
			return
		}
		if r.Method == "GET" {
			reply(w, 200, map[string]any{"vms": []vm{}})
			return
		}
		writes.Add(1)
		reply(w, 502, map[string]any{"secret": "PRIVATE_UPSTREAM"})
	}))
	defer s.Close()
	_, e := clientFor(s).execute(context.Background(), "create", "", map[string]any{"name": "owned", "client_token": "original"})
	if e == nil || writes.Load() != 1 || strings.Contains(e.Error(), "PRIVATE_UPSTREAM") {
		t.Fatal(e, writes.Load())
	}
}
func TestRedirectNeverForwardsProviderBearer(t *testing.T) {
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1) }))
	defer target.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 302) }))
	defer s.Close()
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte("PRIVATE_BEARER"), 0600)
	p := Provider()
	d := schema.TestResourceDataRaw(t, p.Schema, map[string]any{"endpoint": s.URL, "token_file": file})
	m, diags := configure(context.Background(), d)
	if diags.HasError() {
		t.Fatal(diags)
	}
	_, _, e := m.(*api).getVM(context.Background(), "vm-1")
	if e == nil || leaked.Load() != 0 || strings.Contains(e.Error(), "PRIVATE_BEARER") {
		t.Fatal("redirect leak", e, leaked.Load())
	}
}
func TestDestroyQuarantinesOwnedDataAndRefusesProtection(t *testing.T) {
	for _, mode := range []string{"ordinary", "protected", "foreign-owner", "lost-data"} {
		t.Run(mode, func(t *testing.T) {
			var quarantine atomic.Bool
			var writes atomic.Int32
			v := vm{ID: "vm-owned", Name: "owned", Version: 1, State: "stopped", Protected: false, Volumes: []volume{{ID: "data-1", Path: "/private/DATA", Kind: "data", Owner: "vm-owned", Protected: false}}}
			if mode == "protected" {
				v.Protected = true
			}
			if mode == "foreign-owner" {
				v.Volumes[0].Owner = "vm-foreign"
			}
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/vms/vm-owned":
					out := v
					if quarantine.Load() {
						out.State = "quarantined"
						at := float64(1234)
						out.QuarantineAt = &at
						if mode == "lost-data" {
							out.Volumes = nil
						}
					}
					reply(w, 200, map[string]any{"vm": out})
				case "/v1/operations/lookup":
					if quarantine.Load() {
						lookupReply(w, 200, operation{ID: "op-q", Kind: "quarantine", VM: "vm-owned", Status: "succeeded"})
					} else {
						lookupReply(w, 404, operation{})
					}
				case "/v1/vms/vm-owned/quarantine":
					writes.Add(1)
					quarantine.Store(true)
					reply(w, 200, map[string]any{})
				default:
					t.Error("forbidden endpoint", r.URL.Path)
					w.WriteHeader(500)
				}
			}))
			defer s.Close()
			resource := vmResource()
			d := schema.TestResourceDataRaw(t, resource.Schema, map[string]any{})
			d.SetId("vm-owned")
			d.Set("version", 1)
			diags := deleteVM(context.Background(), d, clientFor(s))
			if mode == "ordinary" {
				if diags.HasError() || d.Id() != "" || writes.Load() != 1 {
					t.Fatal(diags, d.Id())
				}
			} else {
				if !diags.HasError() || d.Id() != "vm-owned" {
					t.Fatal("unsafe destroy", diags)
				}
				if mode != "lost-data" && writes.Load() != 0 {
					t.Fatal("protected/unowned mutation")
				}
			}
		})
	}
}

func TestDataSourceOnlyReadsExactStableID(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/vms/vm-observed" {
			t.Error("unexpected data source effect", r.Method, r.URL.Path)
			w.WriteHeader(500)
			return
		}
		calls.Add(1)
		reply(w, 200, map[string]any{"vm": vm{ID: "vm-observed", Name: "observed", Version: 7, State: "active", Protected: true}})
	}))
	defer s.Close()
	resource := vmDataSource()
	d := schema.TestResourceDataRaw(t, resource.Schema, map[string]any{"vm_id": "vm-observed"})
	if diags := resource.ReadContext(context.Background(), d, clientFor(s)); diags.HasError() {
		t.Fatal(diags)
	}
	if calls.Load() != 1 || d.Id() != "vm-observed" || d.Get("version") != 7 || d.Get("power_state") != "running" {
		t.Fatal("incorrect data source readback")
	}
}
