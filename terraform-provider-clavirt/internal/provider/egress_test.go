package provider

import (
	"context"
	"encoding/json"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEgressResources(t *testing.T) {
	for _, kind := range []string{"nat_gateway", "security_group"} {
		t.Run(kind, func(t *testing.T) {
			r := Provider().ResourcesMap["clavirt_"+kind]
			var row map[string]any
			base := "/v1/project-security-groups"
			config := map[string]any{"vpc_id": "net-prod", "name": "egress", "intent_id": "ops-network"}
			if kind == "nat_gateway" {
				base = "/v1/project-nat-gateways"
				config["subnet_ids"] = []any{"net-management"}
			} else {
				config["vm_ids"] = []any{"vm-1"}
				config["egress"] = []any{map[string]any{"protocol": "tcp", "target": "internet", "ports": []any{443, 80}}}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/v1/project" {
					reply(w, 200, map[string]any{"authority_sha256": strings.Repeat("a", 64)})
					return
				}
				if req.Method == "POST" && req.URL.Path != base || req.Method != "POST" && req.URL.Path != base+"/out-id" {
					t.Error(req.URL.Path)
				}
				if req.Method == "GET" {
					if row == nil {
						reply(w, 404, map[string]any{})
						return
					}
					reply(w, 200, map[string]any{"resource": row})
					return
				}
				var body map[string]any
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
					t.Error(err)
					return
				}
				version := body["expected_version"].(float64)
				if body["client_token"] == nil || body["vpc_id"] != "net-prod" || row != nil && row["version"] != version {
					t.Error("wrong intent or revision")
				}
				if req.Method == "DELETE" {
					row = nil
				} else {
					row = body
					row["id"] = "out-id"
					row["kind"] = kind
					row["version"] = version + 1
				}
				reply(w, 200, map[string]any{"resource": row, "operation": operation{ID: "op", Kind: "project_network", Status: "succeeded"}})
			}))
			defer server.Close()
			api := clientFor(server)
			ctx := context.Background()
			d := schema.TestResourceDataRaw(t, r.Schema, config)
			if err := r.CreateContext(ctx, d, api); err.HasError() {
				t.Fatal(err)
			}
			if err := r.ReadContext(ctx, d, api); err.HasError() {
				t.Fatal(err)
			}
			if d.Id() != "out-id" || d.Get("version") != 1 {
				t.Fatal(d.Id())
			}
			if err := d.Set("name", "changed"); err != nil {
				t.Fatal(err)
			}
			if err := r.UpdateContext(ctx, d, api); err.HasError() {
				t.Fatal(err)
			}
			imported := schema.TestResourceDataRaw(t, r.Schema, nil)
			imported.SetId(d.Id())
			if err := r.ReadContext(ctx, imported, api); err.HasError() {
				t.Fatal(err)
			}
			if imported.Get("version") != 2 || imported.Get("name") != "changed" {
				t.Fatal(imported.State())
			}
			if err := r.DeleteContext(ctx, imported, api); err.HasError() {
				t.Fatal(err)
			}
			if row != nil || imported.Id() != "" {
				t.Fatal("still present")
			}
		})
	}
}
