package provider

import (
	"context"
	"encoding/json"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStoppedBridgeSet(t *testing.T) {
	for _, mode := range []string{"attach", "detach", "stale", "lost", "postcheck", "running", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			pin := strings.Repeat("e", 64)
			v := vm{ID: "vm-test", Name: "p-alpha--test", UUID: "uuid", Version: 3, State: "stopped", SubnetID: "sub", Protected: true, ActiveGeneration: "g1", IP: "10.1.1.2"}
			if mode == "running" {
				v.State = "active"
			}
			if mode == "detach" {
				v.BridgePortHash = pin
			}
			writes, observations := 0, 0
			var original string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/vms/vm-test":
					reply(w, 200, map[string]any{"vm": v})
				case "/v1/vms/vm-test/bridge-port":
					var request map[string]any
					json.NewDecoder(r.Body).Decode(&request)
					if request["profile_sha256"] != pin || request["present"] != (mode != "detach") || request["expected_version"] != float64(3) {
						t.Error("wrong target")
					}
					if request["reconcile"] == "observe" {
						observations++
						if request["client_token"] != original {
							t.Error("changed intent")
						}
					} else {
						writes++
						original = request["client_token"].(string)
						v.Version++
						v.BridgePortHash = pin
						if mode == "detach" {
							v.BridgePortHash = ""
						}
						if mode == "lost" {
							w.WriteHeader(502)
							return
						}
						if mode == "postcheck" {
							v.UUID = "other"
						}
					}
					reply(w, 200, map[string]any{"operation": operation{ID: "op-1", Kind: "bridge-port", Status: "succeeded", VM: v.ID}})
				default:
					t.Error(r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			a, r := clientFor(srv), vmResource()
			d := r.TestResourceData()
			d.SetId(v.ID)
			if diags := setVM(d, a, v); diags.HasError() {
				t.Fatal(diags)
			}
			cfg := map[string]any{"power_state": "stopped", "bridge_port_profile_sha256": pin}
			if mode == "detach" {
				delete(cfg, "bridge_port_profile_sha256")
			}
			if mode == "mixed" || mode == "running" {
				cfg["power_state"] = "running"
			}
			ctx := context.Background()
			state := d.State()
			diff, err := r.Diff(ctx, state, terraform.NewResourceConfigRaw(cfg), a)
			if mode == "mixed" || mode == "running" {
				if err == nil {
					t.Fatal("unsafe plan")
				}
				return
			}
			if err != nil || diff == nil || diff.RequiresNew() {
				t.Fatal(diff, err)
			}
			if mode == "stale" {
				v.Version++
			}
			next, diags := r.Apply(ctx, state, diff, a)
			if mode == "stale" || mode == "postcheck" {
				if !diags.HasError() || mode == "stale" && writes != 0 {
					t.Fatal(diags)
				}
				return
			}
			if diags.HasError() || writes != 1 || (observations == 1) != (mode == "lost") {
				t.Fatal(writes, observations, diags)
			}
			diff, err = r.Diff(ctx, next, terraform.NewResourceConfigRaw(cfg), a)
			if err != nil || diff != nil && !diff.Empty() {
				t.Fatal("not converged", err, diff)
			}
		})
	}
}
