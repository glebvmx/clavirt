package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestNetworkResourceRetainsOriginalIntentAndBindsProject(t *testing.T) {
	authority := strings.Repeat("a", 64)
	var firstToken any
	var writes int
	var network *projectNetwork
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == "/v1/project":
			reply(w, 200, map[string]any{"authority_sha256": authority})
		case req.Method == http.MethodPost && req.URL.Path == projectNetworkPath:
			var body map[string]any
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Error(err)
				return
			}
			writes++
			if writes == 1 {
				firstToken = body["client_token"]
				reply(w, 409, map[string]any{})
				return
			}
			if firstToken == nil || firstToken != body["client_token"] {
				t.Error("creation intent changed across applies")
			}
			network = &projectNetwork{ID: "net-private", Name: "private", CIDR: "10.60.0.0/16", Version: 1}
			reply(w, 200, map[string]any{"network": network, "operation": operation{ID: "op-1", Kind: "project_network", Status: "succeeded"}})
		case req.Method == http.MethodGet && req.URL.Path == projectNetworkPath+"/net-private":
			reply(w, 200, map[string]any{"network": network})
		default:
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
			reply(w, 404, map[string]any{})
		}
	}))
	defer server.Close()
	resource := Provider().ResourcesMap["clavirt_vpc"]
	data := schema.TestResourceDataRaw(t, resource.Schema, map[string]any{
		"name": "private", "cidr": "10.60.0.0/16", "intent_id": "first-private-network",
	})
	api := clientFor(server)
	ctx := context.Background()
	if got := resource.CreateContext(ctx, data, api); !got.HasError() || writes != 1 || data.Id() != "" {
		t.Fatalf("unknown create outcome changed state or retried: %v", got)
	}
	if got := resource.CreateContext(ctx, data, api); got.HasError() || writes != 2 || data.Id() != "net-private" || data.Get(netAuthority) != authority {
		t.Fatalf("original intent not restored: %v", got)
	}

	subnet := Provider().ResourcesMap["clavirt_subnet"]
	wrongType := schema.TestResourceDataRaw(t, subnet.Schema, nil)
	wrongType.SetId(data.Id())
	if got := subnet.ReadContext(ctx, wrongType, api); !got.HasError() {
		t.Fatal("VPC adopted as a subnet")
	}

	authority = strings.Repeat("b", 64)
	if got := resource.ReadContext(ctx, data, api); !got.HasError() || data.Id() != "net-private" {
		t.Fatalf("cross-project refresh changed state: %v", got)
	}
}
