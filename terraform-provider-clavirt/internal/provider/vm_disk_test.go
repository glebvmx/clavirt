package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestVMOnlineDiskGrowth(t *testing.T) {
	for _, mode := range []string{"lost-reply", "interrupted", "no-effect", "applied", "stale", "unrelated-growth", "unsupported", "postcheck"} {
		t.Run(mode, func(t *testing.T) {
			size := 0
			initial := vm{ID: "vm-1", UUID: "uuid-1", Name: "p-demo--builder", State: "active", Version: 2,
				DiskGB: 16, ActiveGeneration: "g1", ManagedContract: "v2-stopped", DataDiskGB: &size, SSHKeys: []string{"key"}}
			current := initial
			op := operation{ID: "op-1", VM: initial.ID, Kind: "grow-disk"}
			switch mode {
			case "interrupted", "no-effect":
				op.Status = "blocked"
			case "applied":
				op.Status = "succeeded"
				current.DiskGB, current.Version = 100, 3
			case "unrelated-growth":
				current.DiskGB, current.Version = 100, 3
			case "stale":
				current.Version = 3
			}
			writes, observations := 0, 0
			expectedVersion := initial.Version
			checkRequest := func(request map[string]any) {
				t.Helper()
				if request["client_token"] != token("grow-disk", initial.ID, expectedVersion, 100) || request["size_gb"] != float64(100) ||
					request["expected_version"] != float64(expectedVersion) || len(request) != 3 {
					t.Errorf("disk growth intent changed: %v", request)
				}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/project":
					contract := "v1-online"
					if mode == "unsupported" {
						contract = ""
					}
					reply(w, 200, map[string]any{"os_disk_grow_contract": contract, "project_id": "demo"})
				case "/v1/vms/vm-1":
					reply(w, 200, map[string]any{"vm": current})
				case "/v1/operations/lookup":
					var lookup struct {
						OpType  string         `json:"op_type"`
						VM      string         `json:"vm_id"`
						Request map[string]any `json:"request"`
					}
					if err := json.NewDecoder(r.Body).Decode(&lookup); err != nil || lookup.OpType != op.Kind || lookup.VM != initial.ID {
						t.Error("unexpected lookup", lookup, err)
					}
					checkRequest(lookup.Request)
					if op.Status == "" {
						lookupReply(w, 404, operation{})
					} else {
						lookupReply(w, 200, op)
					}
				case "/v1/vms/vm-1/grow-disk":
					var request map[string]any
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Error(err)
					}
					observe := request["reconcile"] == "observe"
					if observe {
						observations++
						delete(request, "reconcile")
					} else {
						writes++
					}
					checkRequest(request)
					op.Status = "succeeded"
					current.DiskGB, current.Version = 100, expectedVersion+1
					if observe && mode == "no-effect" {
						current.DiskGB, op.Status = initial.DiskGB, "resolved"
					}
					if mode == "postcheck" {
						current.DiskGB = 16
					}
					w.WriteHeader(502) // Uncertain response after journal commit, including after observation.
				default:
					t.Error("unexpected API endpoint", r.URL.Path)
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			a, r := clientFor(srv), vmResource()
			d := r.TestResourceData()
			d.SetId(initial.ID)
			if diags := setVM(d, a, initial); diags.HasError() {
				t.Fatal(diags)
			}
			state := d.State()
			config := terraform.NewResourceConfigRaw(map[string]any{"disk_gb": 100, "power_state": "running"})
			ctx := context.Background()
			diff, err := r.Diff(ctx, state, config, a)
			if err != nil || diff == nil || diff.RequiresNew() || !diff.Attributes["version"].NewComputed {
				t.Fatal("expected online disk update", diff, err)
			}
			next, diags := r.Apply(ctx, state, diff, a)
			success := mode == "lost-reply" || mode == "interrupted" || mode == "applied"
			if diags.HasError() == success || next.ID != initial.ID {
				t.Fatalf("unexpected result %v %v", next, diags)
			}
			if writes > 1 || ((mode == "lost-reply" || mode == "postcheck") != (writes == 1)) ||
				((mode == "interrupted" || mode == "no-effect") != (observations == 1)) {
				t.Fatal("unexpected dispatches/observations", writes, observations)
			}
			if mode == "no-effect" {
				if _, again := r.Apply(ctx, state, diff, a); !again.HasError() || writes != 0 || observations != 1 {
					t.Fatal("original plan dispatched after a resolved no-effect intent", again)
				}
				expectedVersion = current.Version
				// The original token stays resolved. The fresh version has no operation yet.
				op.ID, op.Status = "op-2", ""
				refreshed, ds := r.RefreshWithoutUpgrade(ctx, state, a)
				if ds.HasError() || refreshed.Attributes["version"] != "3" {
					t.Fatal("expected the resolved version", ds)
				}
				replanned, err := r.Diff(ctx, refreshed, config, a)
				if err != nil {
					t.Fatal(err)
				}
				updated, ds := r.Apply(ctx, refreshed, replanned, a)
				if ds.HasError() || updated.Attributes["disk_gb"] != "100" || updated.Attributes["version"] != "4" ||
					writes != 1 || observations != 1 {
					t.Fatal("fresh plan failed to grow the resolved disk", ds, writes, observations)
				}
			}
			if success {
				if next.Attributes["disk_gb"] != "100" || next.Attributes["version"] != "3" {
					t.Fatal("unexpected readback", next.Attributes)
				}
				diff, err := r.Diff(ctx, next, config, a)
				if err != nil || (diff != nil && !diff.Empty()) {
					t.Fatal("growth left a non-empty plan", diff, err)
				}
			}
		})
	}
}

func TestVMDiskPlanRefusesShrinkPowerOrOtherMutation(t *testing.T) {
	r := vmResource()
	state := &terraform.InstanceState{ID: "vm-1", Attributes: map[string]string{
		"id": "vm-1", "disk_gb": "16", "power_state": "running", "vcpus": "2", "data_disk_gb": "0",
	}}
	for _, config := range []map[string]any{
		{"disk_gb": 8}, {"disk_gb": 100, "vcpus": 4}, {"disk_gb": 100, "data_disk_gb": 4},
		{"disk_gb": 100, "power_state": "stopped"},
	} {
		if _, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), nil); err == nil {
			t.Fatal("unsafe change admitted", config)
		}
	}
}

func TestProtectedDataGrowth(t *testing.T) {
	for _, mode := range []string{"lost", "committed", "stale", "foreign", "missing", "unprotected", "wrong-id", "unsupported", "changed", "generation"} {
		t.Run(mode, func(t *testing.T) {
			old, size := 100, 200
			current := vm{ID: "vm-1", UUID: "uuid", Name: "p-demo--agent", State: "active", Version: 2,
				ManagedContract: "v2-stopped", ActiveGeneration: "g1", SSHKeys: []string{"key"}, DiskGB: 32,
				Protected: true, DataDiskGB: &old, CurrentDataDiskGB: &old,
				Volumes: []volume{{ID: "data-1", Owner: "vm-1", Kind: "data", Path: "/data", Protected: true}}}
			op := operation{ID: "op-1", VM: current.ID, Kind: "grow-disk"}
			original := token("grow-disk", current.ID, 2, current.Volumes[0], "g1", old, size)
			writes := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.URL.Path {
				case "/v1/project":
					contract := "v1-online"
					if mode == "unsupported" {
						contract = ""
					}
					reply(w, 200, map[string]any{"project_id": "demo", "data_disk_grow_contract": contract})
				case "/v1/vms/vm-1":
					reply(w, 200, map[string]any{"vm": current})
				case "/v1/operations/lookup", "/v1/vms/vm-1/grow-disk":
					var body map[string]any
					if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
						t.Error(err)
						return
					}
					lookup := req.URL.Path == "/v1/operations/lookup"
					if lookup {
						body, _ = body["request"].(map[string]any)
					}
					if lookup && body["client_token"] != original {
						lookupReply(w, 404, operation{})
						return
					}
					if len(body) != 4 || body["volume_id"] != "data-1" || body["size_gb"] != float64(size) ||
						body["expected_version"] != float64(2) || body["client_token"] != original {
						t.Error("wrong DATA intent")
					}
					if lookup {
						if op.Status == "" {
							lookupReply(w, 404, operation{})
						} else {
							lookupReply(w, 200, op)
						}
						return
					}
					writes++
					op.Status, current.Version, current.CurrentDataDiskGB = "succeeded", 3, &size
					if mode == "changed" {
						current.Volumes[0].Path = "/changed"
					} else if mode == "generation" {
						current.ActiveGeneration = "g2"
					}
					w.WriteHeader(502)
				default:
					t.Error(req.URL.Path)
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			a, r := clientFor(srv), vmResource()
			d := r.TestResourceData()
			d.SetId(current.ID)
			if ds := setVM(d, a, current); ds.HasError() {
				t.Fatal(ds)
			}
			ctx, state := context.Background(), d.State()
			for _, bad := range []map[string]any{
				{"data_disk_gb": 99}, {"data_disk_gb": size, "disk_gb": 40},
				{"data_disk_gb": size, "power_state": "stopped"}, {"data_disk_gb": size, "data_protected": false},
			} {
				if _, err := r.Diff(ctx, state, terraform.NewResourceConfigRaw(bad), a); err == nil {
					t.Fatal("unsafe DATA plan", bad)
				}
			}
			config := terraform.NewResourceConfigRaw(map[string]any{"data_disk_gb": size, "power_state": "running"})
			diff, err := r.Diff(ctx, state, config, a)
			if err != nil || diff == nil || diff.RequiresNew() || !diff.Attributes["version"].NewComputed {
				t.Fatal("expected isolated in-place increase", err)
			}
			switch mode {
			case "committed":
				current.CurrentDataDiskGB, current.Version, op.Status = &size, 3, "succeeded"
			case "stale":
				current.Version = 3
			case "foreign":
				current.Volumes[0].Owner = "foreign"
			case "missing":
				current.CurrentDataDiskGB = nil
			case "unprotected":
				current.Volumes[0].Protected = false
			case "wrong-id":
				current.Volumes[0].ID = "other"
			}
			saved := state.DeepCopy()
			next, ds := r.Apply(ctx, state, diff, a)
			changed := mode == "changed" || mode == "generation"
			if changed {
				if _, repeat := r.Apply(ctx, saved, diff, a); !repeat.HasError() {
					t.Fatal("replay accepted a changed DATA identity")
				}
			}
			ok := mode == "lost" || mode == "committed"
			if ds.HasError() == ok || writes > 1 || (writes == 1) != (mode == "lost" || changed) {
				t.Fatalf("unexpected result %v, writes %d", ds, writes)
			}
			if ok {
				if next.ID != current.ID || next.Attributes["data_disk_gb"] != "200" || next.Attributes["disk_gb"] != "32" {
					t.Fatal("wrong DATA readback")
				}
				if again, err := r.Diff(ctx, next, config, a); err != nil || again != nil && !again.Empty() {
					t.Fatal("DATA plan not empty", err)
				}
			}
		})
	}
}
