package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sort"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

func egressResource(gateway bool) *schema.Resource {
	path, kind, ids := "/v1/project-security-groups", "security_group", "vm_ids"
	if gateway {
		path, kind, ids = "/v1/project-nat-gateways", "nat_gateway", "subnet_ids"
	}
	fields := map[string]*schema.Schema{
		"name":         {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringLenBetween(1, 63)},
		"vpc_id":       {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringMatch(validID, "invalid VPC ID")},
		"intent_id":    {Type: schema.TypeString, Optional: true, Computed: true, ValidateFunc: validation.StringLenBetween(1, 128)},
		ids:            {Type: schema.TypeSet, Required: true, MinItems: 1, MaxItems: 64, Elem: &schema.Schema{Type: schema.TypeString, ValidateFunc: validation.StringMatch(validID, "invalid resource ID")}},
		"version":      {Type: schema.TypeInt, Computed: true},
		"api_endpoint": {Type: schema.TypeString, Computed: true},
		netAuthority:   {Type: schema.TypeString, Computed: true},
	}
	if !gateway {
		fields["peer_vm_ids"] = &schema.Schema{Type: schema.TypeSet, Optional: true, MaxItems: 64, Elem: &schema.Schema{Type: schema.TypeString, ValidateFunc: validation.StringMatch(validID, "invalid peer VM ID")}}
		fields["egress"] = &schema.Schema{Type: schema.TypeList, Required: true, MinItems: 1, MaxItems: 32, Elem: &schema.Resource{Schema: map[string]*schema.Schema{
			"target":   {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringInSlice([]string{"internet", "dns", "peer"}, false)},
			"protocol": {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringInSlice([]string{"tcp", "udp"}, false)},
			"ports":    {Type: schema.TypeSet, Required: true, MinItems: 1, MaxItems: 32, Elem: &schema.Schema{Type: schema.TypeInt, ValidateFunc: validation.IntBetween(1, 65535)}},
		}}}
	}
	r := &schema.Resource{Schema: fields, Importer: &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext}}
	r.CustomizeDiff = func(_ context.Context, d *schema.ResourceDiff, _ any) error {
		if d.Id() == "" && d.NewValueKnown("intent_id") && d.Get("intent_id") == "" {
			return fmt.Errorf("new egress resources require intent_id")
		}
		if d.Id() != "" && (d.HasChange("vpc_id") || d.HasChange("intent_id")) {
			return fmt.Errorf("parent VPC and intent are immutable")
		}
		return nil
	}
	action := func(method string) schema.CreateContextFunc {
		return func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
			a := meta.(*api)
			authority, err := a.networkAuthority(ctx, d)
			if err != nil {
				return failure(err)
			}
			url := path
			if method != http.MethodPost {
				if !validID.MatchString(d.Id()) {
					return diag.Errorf("stable egress ID required")
				}
				url += "/" + d.Id()
			}
			var body map[string]any
			version := plannedVersion(d)
			if method != http.MethodGet {
				if method == http.MethodPost {
					version = 0
				} else if version < 1 {
					return diag.Errorf("missing egress revision")
				}
				body = map[string]any{"vpc_id": d.Get("vpc_id"), "expected_version": version}
				if method != http.MethodDelete {
					body["name"] = d.Get("name")
					members := d.Get(ids).(*schema.Set).List()
					sort.Slice(members, func(i, j int) bool { return members[i].(string) < members[j].(string) })
					body[ids] = members
					if !gateway {
						if peers := d.Get("peer_vm_ids").(*schema.Set).List(); len(peers) > 0 {
							sort.Slice(peers, func(i, j int) bool { return peers[i].(string) < peers[j].(string) })
							body["peer_vm_ids"] = peers
						}
						var rules []map[string]any
						for _, raw := range d.Get("egress").([]any) {
							rule := raw.(map[string]any)
							ports := rule["ports"].(*schema.Set).List()
							sort.Slice(ports, func(i, j int) bool { return ports[i].(int) < ports[j].(int) })
							rules = append(rules, map[string]any{"target": rule["target"], "protocol": rule["protocol"], "ports": ports})
						}
						body["egress"] = rules
					}
				}
				if method == http.MethodPost {
					if d.Get("intent_id") == "" {
						return diag.Errorf("unique intent_id required")
					}
					body["client_token"] = token(kind, d.Get("intent_id"))
				} else {
					body["client_token"] = token(kind, method, d.Id(), body)
				}
			}
			status, raw, err := a.client.Call(ctx, method, url, body)
			if err == nil && method == http.MethodGet && status == 404 {
				d.SetId("")
				return nil
			}
			if err != nil || status != 200 {
				return failure(safeHTTP(status))
			}
			if method != http.MethodGet {
				var receipt struct {
					Operation operation `json:"operation"`
				}
				if decode(raw, &receipt) != nil || receipt.Operation.ID == "" || receipt.Operation.Kind != "project_network" || receipt.Operation.Status != "succeeded" {
					return diag.Errorf("unconfirmed egress intent, reconcile before retry")
				}
			}
			if method == http.MethodDelete {
				status, _, err := a.client.Call(ctx, http.MethodGet, url, nil)
				if err != nil || status != http.StatusNotFound {
					return diag.Errorf("egress deletion not confirmed")
				}
				d.SetId("")
				return nil
			}
			type receiptBody struct {
				Resource struct {
					ID      string           `json:"id"`
					Kind    string           `json:"kind"`
					Parent  string           `json:"vpc_id"`
					Name    string           `json:"name"`
					Version int              `json:"version"`
					Subnets []string         `json:"subnet_ids"`
					VMs     []string         `json:"vm_ids"`
					Peers   []string         `json:"peer_vm_ids"`
					Rules   []map[string]any `json:"egress"`
				} `json:"resource"`
			}
			var response receiptBody
			if decode(raw, &response) != nil {
				return diag.Errorf("invalid egress response")
			}
			row := response.Resource
			if !validID.MatchString(row.ID) || row.Kind != kind || row.Version < 1 || row.Name == "" || !validID.MatchString(row.Parent) || (d.Id() != "" && row.ID != d.Id()) || (d.Get("vpc_id") != "" && row.Parent != d.Get("vpc_id")) {
				return diag.Errorf("egress identity mismatch")
			}
			if method != http.MethodGet {
				expected := map[string]any{ids: body[ids]}
				actual := map[string]any{ids: row.Subnets}
				if !gateway {
					expected["peer_vm_ids"] = body["peer_vm_ids"]
					actual["peer_vm_ids"] = row.Peers
					expected["egress"] = body["egress"]
					actual[ids], actual["egress"] = row.VMs, row.Rules
				}
				want, werr := json.Marshal(expected)
				got, gerr := json.Marshal(actual)
				if row.Version != version+1 || row.Name != body["name"] || werr != nil || gerr != nil || string(want) != string(got) {
					return diag.Errorf("egress receipt differs from request")
				}
				status, raw, err = a.client.Call(ctx, http.MethodGet, path+"/"+row.ID, nil)
				response = receiptBody{}
				if err != nil || status != http.StatusOK || decode(raw, &response) != nil || !reflect.DeepEqual(row, response.Resource) {
					return diag.Errorf("egress readback differs from receipt, reconcile before retry")
				}
			}
			values := map[string]any{"vpc_id": row.Parent, "name": row.Name, "version": row.Version, "api_endpoint": a.client.BaseURL, netAuthority: authority}
			if gateway {
				values[ids] = row.Subnets
			} else {
				values[ids] = row.VMs
				values["egress"] = row.Rules
				values["peer_vm_ids"] = row.Peers
			}
			for key, val := range values {
				if err := d.Set(key, val); err != nil {
					return failure(err)
				}
			}
			d.SetId(row.ID)
			return nil
		}
	}
	r.CreateContext = action("POST")
	r.ReadContext = schema.ReadContextFunc(action("GET"))
	r.UpdateContext = schema.UpdateContextFunc(action("PUT"))
	r.DeleteContext = schema.DeleteContextFunc(action("DELETE"))
	return r
}
