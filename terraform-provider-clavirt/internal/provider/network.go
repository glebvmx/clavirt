package provider

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const projectNetworkPath = "/v1/project-networks"
const netAuthority = "project_authority"

type projectNetwork struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	CIDR  string `json:"cidr"`
	VPCID string `json:"vpc_id"`

	Version int `json:"version"`
}

func networkResource(subnet bool) *schema.Resource {
	fields := map[string]*schema.Schema{
		"name":         {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringLenBetween(1, 63)},
		"cidr":         {Type: schema.TypeString, Required: true},
		"intent_id":    {Type: schema.TypeString, Optional: true, Computed: true, ValidateFunc: validation.StringLenBetween(1, 128)},
		"version":      {Type: schema.TypeInt, Computed: true},
		"api_endpoint": {Type: schema.TypeString, Computed: true},
		netAuthority:   {Type: schema.TypeString, Computed: true},
	}
	if subnet {
		fields["vpc_id"] = &schema.Schema{Type: schema.TypeString, Required: true}
	}
	r := &schema.Resource{
		Schema: fields,
		CustomizeDiff: func(_ context.Context, d *schema.ResourceDiff, _ any) error {
			if d.Id() == "" {
				if d.NewValueKnown("intent_id") && d.Get("intent_id").(string) == "" {
					return fmt.Errorf("new project network requires an explicit unique intent_id")
				}
				return nil
			}
			if d.HasChange("cidr") || d.HasChange("intent_id") || subnet && d.HasChange("vpc_id") {
				return fmt.Errorf("network CIDR, parent VPC and intent_id are immutable")
			}
			return nil
		},
	}
	r.ReadContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		if !validID.MatchString(d.Id()) {
			return diag.Errorf("read requires a stable project network ID")
		}
		a := meta.(*api)
		authority, err := a.networkAuthority(ctx, d)
		if err != nil {
			return failure(err)
		}
		status, response, err := a.client.Call(ctx, http.MethodGet, projectNetworkPath+"/"+url.PathEscape(d.Id()), nil)
		if err == nil && status == 404 && d.Get(netAuthority).(string) != "" {
			d.SetId("")
			return nil
		}
		if err != nil || status != 200 {
			return failure(safeHTTP(status))
		}
		network, err := parseNetwork(response, d.Id(), subnet)
		if err != nil {
			return failure(err)
		}
		return setProjectNetwork(d, a, authority, network)
	}
	r.Importer = &schema.ResourceImporter{StateContext: func(_ context.Context, d *schema.ResourceData, _ any) ([]*schema.ResourceData, error) {
		if !validID.MatchString(d.Id()) {
			return nil, fmt.Errorf("import requires a stable project network ID")
		}
		return []*schema.ResourceData{d}, d.Set("intent_id", token("network-import", d.Id()))
	}}
	r.CreateContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		return changeNetwork(ctx, d, meta.(*api), subnet, http.MethodPost)
	}
	r.UpdateContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		return changeNetwork(ctx, d, meta.(*api), subnet, http.MethodPut)
	}
	r.DeleteContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		return changeNetwork(ctx, d, meta.(*api), subnet, http.MethodDelete)
	}
	return r
}

func (a *api) networkAuthority(ctx context.Context, d *schema.ResourceData) (string, error) {
	if err := bound(d, a); err != nil {
		return "", err
	}
	status, response, err := a.client.Call(ctx, http.MethodGet, "/v1/project", nil)
	var project struct {
		Authority string `json:"authority_sha256"`
	}
	if err != nil || status != 200 {
		return "", safeHTTP(status)
	}
	if decode(response, &project) != nil || len(project.Authority) != 64 {
		return "", fmt.Errorf("project authority unavailable")
	}
	if _, err := hex.DecodeString(project.Authority); err != nil {
		return "", fmt.Errorf("project authority unavailable")
	}
	if previous := d.Get(netAuthority).(string); previous != "" && previous != project.Authority {
		return "", fmt.Errorf("project authority changed")
	}
	return project.Authority, nil
}

func parseNetwork(response any, expectedID string, subnet bool) (projectNetwork, error) {
	var out struct {
		Network projectNetwork `json:"network"`
	}
	if err := decode(response, &out); err != nil {
		return out.Network, err
	}
	n := out.Network
	if !validID.MatchString(n.ID) || n.Version < 1 || (expectedID != "" && n.ID != expectedID) || subnet != (n.VPCID != "") {
		return n, fmt.Errorf("project network identity, kind or version mismatch")
	}
	return n, nil
}

func setProjectNetwork(d *schema.ResourceData, a *api, authority string, n projectNetwork) diag.Diagnostics {
	fields := map[string]any{"name": n.Name, "cidr": n.CIDR, "version": n.Version, "api_endpoint": a.client.BaseURL, netAuthority: authority}
	if n.VPCID != "" {
		fields["vpc_id"] = n.VPCID
	}
	for key, value := range fields {
		if err := d.Set(key, value); err != nil {
			return failure(err)
		}
	}
	d.SetId(n.ID)
	return nil
}

func changeNetwork(ctx context.Context, d *schema.ResourceData, a *api, subnet bool, method string) diag.Diagnostics {
	authority, err := a.networkAuthority(ctx, d)
	if err != nil {
		return failure(err)
	}
	path := projectNetworkPath
	version := plannedVersion(d)
	if method == http.MethodPost {
		if d.Get("intent_id").(string) == "" {
			return diag.Errorf("new project network requires an explicit unique intent_id")
		}
	} else {
		if !validID.MatchString(d.Id()) || version < 1 {
			return diag.Errorf("project network mutation requires a stable ID and version")
		}
		path += "/" + url.PathEscape(d.Id())
	}
	request := map[string]any{"expected_version": version}
	if method != http.MethodDelete {
		request["name"], request["cidr"] = d.Get("name"), d.Get("cidr")
		if subnet {
			request["vpc_id"] = d.Get("vpc_id")
		}
	}
	if method == http.MethodPost {
		request["client_token"] = token("project-network-create", d.Get("intent_id"))
	} else {
		request["client_token"] = token("project-network", method, d.Id(), request)
	}
	status, response, err := a.client.Call(ctx, method, path, request)
	if err != nil || status != 200 {
		return failure(safeHTTP(status))
	}
	var receipt struct {
		Operation operation `json:"operation"`
	}
	if decode(response, &receipt) != nil || !validID.MatchString(receipt.Operation.ID) ||
		receipt.Operation.Kind != "project_network" || receipt.Operation.Status != "succeeded" {
		return diag.Errorf("project network operation result unavailable")
	}
	if method == http.MethodDelete {
		d.SetId("")
		return nil
	}
	network, err := parseNetwork(response, d.Id(), subnet)
	if err != nil {
		return failure(err)
	}
	if network.Version != version+1 || network.Name != request["name"] || network.CIDR != request["cidr"] ||
		(subnet && network.VPCID != request["vpc_id"]) {
		return diag.Errorf("committed project network differs from the original intent")
	}
	status, response, err = a.client.Call(ctx, http.MethodGet, projectNetworkPath+"/"+url.PathEscape(network.ID), nil)
	if err != nil || status != 200 {
		return failure(safeHTTP(status))
	}
	observed, err := parseNetwork(response, network.ID, subnet)
	if err != nil || observed != network {
		return diag.Errorf("current project network differs from the committed intent")
	}
	return setProjectNetwork(d, a, authority, network)
}
