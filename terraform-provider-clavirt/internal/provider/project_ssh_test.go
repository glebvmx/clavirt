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

func TestProjectSSHProvider(t *testing.T) {
	p := sshResource()
	authority := strings.Repeat("a", 64)
	state := sshState{Authority: authority, User: "ansible", Keys: []string{}, Ready: true, Guests: map[string]string{"vm-1": "verified"}}
	writes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sshPath {
			t.Error("wrong SSH route")
		}
		if r.Method == "PUT" {
			var body struct {
				Keys      []string `json:"keys"`
				Version   int      `json:"expected_version"`
				Authority string   `json:"authority"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || state.Version != body.Version || body.Authority != authority {
				t.Error("wrong SSH intent")
			}
			writes++
			state.Keys = body.Keys
			state.Version++
			if writes == 1 {
				reply(w, 503, map[string]any{})
				return
			}
		}
		reply(w, 200, state)
	}))
	defer srv.Close()
	api := clientFor(srv)
	ctx := context.Background()
	key := "ssh-ed25519 " + strings.Repeat("A", 68)
	d := schema.TestResourceDataRaw(t, p.Schema, map[string]any{netAuthority: authority, "keys": []any{key}})
	if err := p.CreateContext(ctx, d, api); err.HasError() {
		t.Fatal(err)
	}
	if err := p.ReadContext(ctx, d, api); err.HasError() || d.Id() != authority || d.Get("version") != 1 || writes != 1 {
		t.Fatal(err)
	}
	if err := d.Set("keys", []string{"ssh-ed25519 " + strings.Repeat("B", 68)}); err != nil {
		t.Fatal(err)
	}
	if err := p.UpdateContext(ctx, d, api); err.HasError() || writes != 2 {
		t.Fatal(err)
	}
	if err := p.DeleteContext(ctx, d, api); err.HasError() || writes != 3 || len(state.Keys) != 0 {
		t.Fatal(err)
	}
}
