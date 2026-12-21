package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestALBResourceLifecycleImportAndIntent(t *testing.T) {
	ctx := context.Background()
	authority := strings.Repeat("a", 64)
	const id = "alb-git"
	const receiptID = "op-alb"
	var committed *projectALB
	var attemptedCreate map[string]any
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == "/v1/project":
			reply(w, 200, map[string]any{"authority_sha256": authority})
			return
		case req.URL.Path == projectALBPath+"/"+id && req.Method == http.MethodGet:
			if committed == nil {
				reply(w, 404, map[string]any{})
			} else {
				reply(w, 200, map[string]any{"alb": committed})
			}
			return
		case req.Method == http.MethodPost && req.URL.Path == projectALBPath:
		case req.URL.Path == projectALBPath+"/"+id && (req.Method == http.MethodPut || req.Method == http.MethodDelete):
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			reply(w, 404, map[string]any{})
			return
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Error(err)
			reply(w, 400, map[string]any{})
			return
		}
		writes++
		result := map[string]any{"operation": operation{ID: receiptID, Kind: "project_network", Status: "succeeded"}}
		if req.Method == http.MethodDelete {
			if body["expected_version"] != float64(2) || body["vpc_id"] != "net-vpc" || len(body) != 3 {
				t.Errorf("unexpected delete intent %v", body)
			}
			committed = nil
			reply(w, 200, result)
			return
		}
		if writes == 1 {
			attemptedCreate = body
			reply(w, 409, map[string]any{})
			return
		}
		if writes == 2 && !reflect.DeepEqual(body, attemptedCreate) {
			t.Error("retry sent a different original ALB intent")
		}
		if len(body) != 10 || body["certificate_ref"] != "git-ci" || body["client_token"] == "" {
			t.Errorf("unexpected ALB request %v", body)
		}
		var spec albSpec
		if err := decode(body, &spec); err != nil {
			t.Error(err)
			reply(w, 400, map[string]any{})
			return
		}
		committed = &projectALB{
			ID: id, Name: body["name"].(string), Frontend: body["frontend_ip"].(string),
			Version: int(body["expected_version"].(float64)) + 1, Spec: spec,
		}
		result["alb"] = committed
		reply(w, 200, result)
	}))
	defer server.Close()

	resource := Provider().ResourcesMap["clavirt_alb"]
	target := func(port int) []any { return []any{map[string]any{"vm_id": "vm-app", "port": port}} }
	httpRoutes := []any{map[string]any{
		"hostname": "git.clavirt.test", "path_prefix": "/git",
		"health_path": "/ready", "targets": target(8080),
	}}
	data := schema.TestResourceDataRaw(t, resource.Schema, map[string]any{
		"name": "git", "frontend_ip": "10.60.1.90", "vpc_id": "net-vpc", "apps_subnet_id": "net-apps",
		"proxy_vm_id": "vm-proxy", "certificate_ref": "git-ci", "git_ssh": target(22),
		"http_routes": httpRoutes, "intent_id": "test-alb-create",
	})
	a := clientFor(server)
	if got := resource.CreateContext(ctx, data, a); !got.HasError() || data.Id() != "" || writes != 1 {
		t.Fatalf("create returned unconfirmed state or retried: %v", got)
	}
	if got := resource.CreateContext(ctx, data, a); got.HasError() || data.Id() != id || data.Get("version") != 1 {
		t.Fatalf("replayed create: %v", got)
	}
	imported := schema.TestResourceDataRaw(t, resource.Schema, nil)
	imported.SetId(id)
	if _, err := resource.Importer.StateContext(ctx, imported, a); err != nil {
		t.Fatal(err)
	}
	if got := resource.ReadContext(ctx, imported, a); got.HasError() || imported.Get("vpc_id") != "net-vpc" ||
		imported.Get("certificate_ref") != "git-ci" || !reflect.DeepEqual(data.Get("http_routes"), imported.Get("http_routes")) || writes != 2 {
		t.Fatalf("import did not match the current state: %v", got)
	}
	if err := data.Set("name", "git-next"); err != nil {
		t.Fatal(err)
	}
	if got := resource.UpdateContext(ctx, data, a); got.HasError() || data.Get("version") != 2 {
		t.Fatalf("update: %v", got)
	}
	if got := resource.DeleteContext(ctx, data, a); got.HasError() || data.Id() != "" || writes != 4 {
		t.Fatalf("delete: %v", got)
	}
}

func TestALBUpdateLostReply(t *testing.T) {
	for _, scenario := range []string{"committed", "running", "missing", "wrong-kind", "stale", "different-routes", "conflict"} {
		t.Run(scenario, func(t *testing.T) {
			resource := albResource()
			target := []any{map[string]any{"vm_id": "vm-app", "port": 8081}}
			config := map[string]any{
				"name": "shared", "frontend_ip": "10.0.0.5", "vpc_id": "vpc-1", "apps_subnet_id": "net-apps",
				"proxy_vm_id": "vm-proxy", "certificate_ref": "test", "git_ssh": target,
				"http_routes": []any{map[string]any{
					"hostname": "app.test", "path_prefix": "/", "health_path": "/ready", "targets": target,
				}},
			}
			data := schema.TestResourceDataRaw(t, resource.Schema, config)
			data.SetId("alb-test")
			if err := data.Set("version", 2); err != nil {
				t.Fatal(err)
			}
			record, err := plannedALB(data)
			if err != nil {
				t.Fatal(err)
			}
			record.Version = 3
			var original string
			writes, lookups, reads := 0, 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/project":
					reply(w, 200, map[string]any{"authority_sha256": strings.Repeat("a", 64)})
				case "PUT /v1/project-albs/alb-test":
					writes++
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil || body["expected_version"] != float64(2) {
						t.Error("invalid PUT")
					}
					original, _ = body["client_token"].(string)
					if scenario == "conflict" {
						reply(w, 409, map[string]any{})
						return
					}
					panic(http.ErrAbortHandler)
				case "POST /v1/project-network-intents/lookup":
					lookups++
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || original == "" ||
						body["client_token"] != original || r.URL.RawQuery != "" {
						t.Error("lookup did not use the original token in the body")
					}
					op := operation{ID: "op-original", Kind: "project_network", Status: "succeeded"}
					switch scenario {
					case "missing":
						reply(w, 404, map[string]any{"intent_lookup_contract": "v1"})
						return
					case "running":
						op.Status = "running"
					case "wrong-kind":
						op.Kind = "create"
					}
					reply(w, 200, map[string]any{"operation": op})
				case "GET /v1/project-albs/alb-test":
					reads++
					if scenario == "stale" {
						record.Version = 2
					}
					if scenario == "different-routes" {
						record.Spec.HTTPRoutes[0].Hostname = "other.test"
					}
					reply(w, 200, map[string]any{"alb": record})
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
					w.WriteHeader(400)
				}
			}))
			defer server.Close()
			state := data.State()
			state.Attributes["http_routes.0.hostname"] = "old.test"
			ctx := context.Background()
			client := clientFor(server)
			diff, err := resource.Diff(ctx, state, terraform.NewResourceConfigRaw(config), client)
			if err != nil || diff.Empty() {
				t.Fatalf("expected route update: %v", err)
			}
			next, result := resource.Apply(ctx, state, diff, client)
			wantLookups, wantReads := 1, 0
			switch scenario {
			case "conflict":
				wantLookups = 0
			case "committed", "stale", "different-routes":
				wantReads = 1
			}
			if writes != 1 || lookups != wantLookups || reads != wantReads {
				t.Fatalf("PUTs %d, lookups %d, GETs %d", writes, lookups, reads)
			}
			wantVersion, wantHost := "2", "old.test"
			if scenario == "committed" {
				wantVersion, wantHost = "3", "app.test"
			}
			if result.HasError() != (scenario != "committed") || next == nil || next.ID != "alb-test" ||
				next.Attributes["version"] != wantVersion || next.Attributes["http_routes.0.hostname"] != wantHost {
				t.Fatalf("unexpected Terraform state after PUT: %v", result)
			}
		})
	}
}
