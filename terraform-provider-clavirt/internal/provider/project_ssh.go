package provider

import (
	"context"
	"fmt"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
	"net/http"
	"regexp"
	"slices"
	"time"
)

type sshState struct {
	Authority string            `json:"authority"`
	User      string            `json:"user"`
	Version   int               `json:"version"`
	Keys      []string          `json:"keys"`
	Guests    map[string]string `json:"guests"`
	Ready     bool              `json:"ready"`
}

func sshResource() *schema.Resource {
	return &schema.Resource{
		Schema: map[string]*schema.Schema{
			netAuthority: {Type: schema.TypeString, Required: true, ForceNew: true, ValidateFunc: validation.StringMatch(regexp.MustCompile("^[0-9a-f]{64}$"), "expected project authority")},
			"keys":       {Type: schema.TypeSet, Required: true, MinItems: 1, MaxItems: 16, Elem: &schema.Schema{Type: schema.TypeString, ValidateFunc: validation.StringMatch(regexp.MustCompile("^ssh-ed25519 [A-Za-z0-9+/]{68}$"), "expected canonical Ed25519 public key without comment")}},
			"version":    {Type: schema.TypeInt, Computed: true},
			"guests":     {Type: schema.TypeMap, Computed: true, Elem: &schema.Schema{Type: schema.TypeString}},
			"ready":      {Type: schema.TypeBool, Computed: true},
		},
		CreateContext: sshWrite(false), UpdateContext: schema.UpdateContextFunc(sshWrite(false)), DeleteContext: schema.DeleteContextFunc(sshWrite(true)),
		ReadContext: func(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
			v, err := getSSH(ctx, d, m.(*api))
			if err != nil {
				return diag.FromErr(err)
			}
			if len(v.Keys) == 0 {
				d.SetId("")
				return nil
			}
			return setSSH(d, v)
		},
	}
}

const sshPath = "/v1/project-ssh-access"

func getSSH(ctx context.Context, d *schema.ResourceData, a *api) (sshState, error) {
	var v sshState
	status, payload, err := a.client.Call(ctx, http.MethodGet, sshPath, nil)
	if err != nil || status != 200 || decode(payload, &v) != nil || v.Authority != d.Get(netAuthority).(string) || v.User != "ansible" || v.Keys == nil || v.Guests == nil || v.Version < 0 || d.Id() != "" && d.Id() != v.Authority {
		return v, fmt.Errorf("SSH inventory unavailable or project binding differs")
	}
	return v, nil
}

func setSSH(d *schema.ResourceData, v sshState) diag.Diagnostics {
	for k, x := range map[string]any{"version": v.Version, "keys": v.Keys, "guests": v.Guests, "ready": v.Ready} {
		if err := d.Set(k, x); err != nil {
			return diag.FromErr(err)
		}
	}
	d.SetId(v.Authority)
	return nil
}

func sshWrite(remove bool) schema.CreateContextFunc {
	return func(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
		a := m.(*api)
		want := []string{}
		if !remove {
			for _, key := range d.Get("keys").(*schema.Set).List() {
				want = append(want, key.(string))
			}
			slices.Sort(want)
		}
		v, err := getSSH(ctx, d, a)
		if err != nil {
			return diag.FromErr(err)
		}
		if !slices.Equal(want, v.Keys) {
			if d.Id() == "" && len(v.Keys) > 0 || d.Id() != "" && v.Version != d.Get("version").(int) {
				return diag.Errorf("project SSH state changed, refresh plan")
			}
			body := map[string]any{"authority": v.Authority, "expected_version": v.Version, "keys": want}
			status, _, writeErr := a.client.Call(ctx, http.MethodPut, sshPath, body)
			if writeErr == nil && status >= 400 && status < 500 {
				return diag.Errorf("project SSH change refused (HTTP %d)", status)
			}
			// An ambiguous outcome is read back, never reissued here.
			v.Version++
		}
		until, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		for {
			got, err := getSSH(until, d, a)
			if err != nil || got.Version != v.Version || !slices.Equal(got.Keys, want) {
				return diag.Errorf("unconfirmed SSH policy, reconcile the original version")
			}
			if got.Ready {
				if remove {
					d.SetId("")
					return nil
				}
				return setSSH(d, got)
			}
			select {
			case <-until.Done():
				return diag.Errorf("SSH policy pending guest verification")
			case <-time.After(2 * time.Second):
			}
		}
	}
}
