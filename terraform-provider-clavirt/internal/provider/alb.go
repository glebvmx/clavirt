package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"reflect"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const projectALBPath = "/v1/project-albs"

type albTarget struct {
	VMID string `json:"vm_id"`
	Port int    `json:"port"`
}

type albRoute struct {
	Hostname   string      `json:"hostname"`
	PathPrefix string      `json:"path_prefix"`
	HealthPath string      `json:"health_path"`
	Targets    []albTarget `json:"targets"`
}

type albSpec struct {
	VPCID          string     `json:"vpc_id"`
	AppsSubnetID   string     `json:"apps_subnet_id"`
	ProxyVMID      string     `json:"proxy_vm_id"`
	CertificateRef string     `json:"certificate_ref"`
	HTTPRoutes     []albRoute `json:"http_routes"`
	GitSSH         albTarget  `json:"git_ssh"`
}

type projectALB struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Frontend string  `json:"frontend_ip"`
	Version  int     `json:"version"`
	Spec     albSpec `json:"spec"`
}

func albResource() *schema.Resource {
	id := func() *schema.Schema {
		return &schema.Schema{Type: schema.TypeString, Required: true, ValidateFunc: validation.StringMatch(validID, "stable project ID required")}
	}
	target := &schema.Resource{Schema: map[string]*schema.Schema{
		"vm_id": id(),
		"port":  {Type: schema.TypeInt, Required: true, ValidateFunc: validation.IntBetween(1, 65535)},
	}}
	route := &schema.Resource{Schema: map[string]*schema.Schema{
		"hostname":    {Type: schema.TypeString, Required: true},
		"path_prefix": {Type: schema.TypeString, Required: true},
		"health_path": {Type: schema.TypeString, Required: true},
		"targets":     {Type: schema.TypeList, Required: true, MinItems: 1, MaxItems: 32, Elem: target},
	}}
	r := &schema.Resource{
		Schema: map[string]*schema.Schema{
			"name":           {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringLenBetween(1, 63)},
			"frontend_ip":    {Type: schema.TypeString, Required: true, ValidateFunc: validation.IsIPv4Address},
			"vpc_id":         id(),
			"apps_subnet_id": id(),
			"proxy_vm_id":    id(),
			"certificate_ref": {
				Type: schema.TypeString, Required: true,
				Description: "Name of the certificate provisioned on the proxy VM. Terraform stores the reference only.",
			},
			"http_routes":  {Type: schema.TypeList, Required: true, MinItems: 1, MaxItems: 64, Elem: route},
			"git_ssh":      {Type: schema.TypeList, Required: true, MinItems: 1, MaxItems: 1, Elem: target},
			"intent_id":    {Type: schema.TypeString, Optional: true, Computed: true, ValidateFunc: validation.StringLenBetween(1, 128)},
			"version":      {Type: schema.TypeInt, Computed: true},
			"api_endpoint": {Type: schema.TypeString, Computed: true},
			netAuthority:   {Type: schema.TypeString, Computed: true},
		},
		CustomizeDiff: func(_ context.Context, d *schema.ResourceDiff, _ any) error {
			if d.Id() == "" {
				if d.NewValueKnown("intent_id") && d.Get("intent_id").(string) == "" {
					return fmt.Errorf("new project ALB requires an explicit unique intent_id")
				}
				return nil
			}
			for _, key := range []string{"frontend_ip", "vpc_id", "apps_subnet_id", "proxy_vm_id", "intent_id"} {
				if d.HasChange(key) {
					return fmt.Errorf("project ALB %s is immutable", key)
				}
			}
			return nil
		},
		ReadContext: readProjectALB,
		Importer: &schema.ResourceImporter{StateContext: func(_ context.Context, d *schema.ResourceData, _ any) ([]*schema.ResourceData, error) {
			if !validID.MatchString(d.Id()) {
				return nil, fmt.Errorf("import requires a stable project ALB ID")
			}
			return []*schema.ResourceData{d}, d.Set("intent_id", token("alb-import", d.Id()))
		}},
	}
	r.CreateContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		return changeProjectALB(ctx, d, meta.(*api), http.MethodPost)
	}
	r.UpdateContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		result := changeProjectALB(ctx, d, meta.(*api), http.MethodPut)
		// SDKv2 otherwise persists proposed routes even if the PUT failed.
		d.Partial(result.HasError())
		return result
	}
	r.DeleteContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		return changeProjectALB(ctx, d, meta.(*api), http.MethodDelete)
	}
	return r
}

func parseProjectALB(response any, expectedID string) (projectALB, error) {
	var result struct {
		ALB projectALB `json:"alb"`
	}
	if err := decode(response, &result); err != nil {
		return result.ALB, err
	}
	record := result.ALB
	if !validID.MatchString(record.ID) || record.Version < 1 || (expectedID != "" && expectedID != record.ID) ||
		!validID.MatchString(record.Spec.VPCID) || !validID.MatchString(record.Spec.AppsSubnetID) || !validID.MatchString(record.Spec.ProxyVMID) {
		return record, fmt.Errorf("project ALB identity or version differs")
	}
	return record, nil
}

func readProjectALB(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	if !validID.MatchString(d.Id()) {
		return diag.Errorf("read requires a stable project ALB ID")
	}
	a := meta.(*api)
	authority, err := a.networkAuthority(ctx, d)
	if err != nil {
		return failure(err)
	}
	status, response, err := a.client.Call(ctx, http.MethodGet, projectALBPath+"/"+url.PathEscape(d.Id()), nil)
	if err == nil && status == 404 && d.Get(netAuthority).(string) != "" {
		d.SetId("")
		return nil
	}
	if err != nil || status != 200 {
		return failure(safeHTTP(status))
	}
	record, err := parseProjectALB(response, d.Id())
	if err != nil {
		return failure(err)
	}
	if previous := d.Get("vpc_id").(string); previous != "" && record.Spec.VPCID != previous {
		return diag.Errorf("project ALB VPC changed")
	}
	return setProjectALB(d, a, authority, record)
}

func albTargetValue(field any) albTarget {
	value := field.(map[string]any)
	return albTarget{VMID: value["vm_id"].(string), Port: value["port"].(int)}
}

func plannedALB(d *schema.ResourceData) (projectALB, error) {
	record := projectALB{ID: d.Id(), Name: d.Get("name").(string), Frontend: d.Get("frontend_ip").(string), Version: plannedVersion(d)}
	record.Spec = albSpec{
		VPCID: d.Get("vpc_id").(string), AppsSubnetID: d.Get("apps_subnet_id").(string),
		ProxyVMID: d.Get("proxy_vm_id").(string), CertificateRef: d.Get("certificate_ref").(string),
	}
	ssh := d.Get("git_ssh").([]any)
	if len(ssh) != 1 || ssh[0] == nil {
		return record, fmt.Errorf("one Git SSH target is required")
	}
	record.Spec.GitSSH = albTargetValue(ssh[0])
	for _, block := range d.Get("http_routes").([]any) {
		if block == nil {
			return record, fmt.Errorf("empty ALB route")
		}
		value := block.(map[string]any)
		route := albRoute{
			Hostname: value["hostname"].(string), PathPrefix: value["path_prefix"].(string), HealthPath: value["health_path"].(string),
		}
		for _, target := range value["targets"].([]any) {
			if target == nil {
				return record, fmt.Errorf("empty ALB route target")
			}
			route.Targets = append(route.Targets, albTargetValue(target))
		}
		record.Spec.HTTPRoutes = append(record.Spec.HTTPRoutes, route)
	}
	return record, nil
}

func setProjectALB(d *schema.ResourceData, a *api, authority string, record projectALB) diag.Diagnostics {
	target := func(t albTarget) map[string]any { return map[string]any{"vm_id": t.VMID, "port": t.Port} }
	spec := record.Spec
	routes := make([]any, 0, len(spec.HTTPRoutes))
	for _, route := range spec.HTTPRoutes {
		targets := make([]any, 0, len(route.Targets))
		for _, entry := range route.Targets {
			targets = append(targets, target(entry))
		}
		routes = append(routes, map[string]any{
			"hostname": route.Hostname, "path_prefix": route.PathPrefix, "health_path": route.HealthPath, "targets": targets,
		})
	}
	fields := map[string]any{
		"name": record.Name, "frontend_ip": record.Frontend, "version": record.Version,
		"vpc_id": spec.VPCID, "apps_subnet_id": spec.AppsSubnetID, "proxy_vm_id": spec.ProxyVMID,
		"certificate_ref": spec.CertificateRef, "http_routes": routes, "git_ssh": []any{target(spec.GitSSH)},
		"api_endpoint": a.client.BaseURL, netAuthority: authority,
	}
	for key, value := range fields {
		if err := d.Set(key, value); err != nil {
			return failure(err)
		}
	}
	d.SetId(record.ID)
	return nil
}

func changeProjectALB(ctx context.Context, d *schema.ResourceData, a *api, method string) diag.Diagnostics {
	authority, err := a.networkAuthority(ctx, d)
	if err != nil {
		return failure(err)
	}
	path := projectALBPath
	version := plannedVersion(d)
	intent := d.Get("intent_id").(string)
	vpcID := d.Get("vpc_id").(string)
	if !validID.MatchString(vpcID) {
		return diag.Errorf("ALB mutation requires a stable VPC ID")
	}
	if method == http.MethodPost {
		if intent == "" {
			return diag.Errorf("new project ALB requires an explicit unique intent_id")
		}
	} else {
		if !validID.MatchString(d.Id()) || version < 1 {
			return diag.Errorf("project ALB mutation requires a stable ID and version")
		}
		path += "/" + url.PathEscape(d.Id())
	}
	request := map[string]any{"expected_version": version, "vpc_id": vpcID}
	var desired projectALB
	if method != http.MethodDelete {
		desired, err = plannedALB(d)
		if err != nil {
			return failure(err)
		}
		spec := desired.Spec
		request["name"], request["frontend_ip"] = desired.Name, desired.Frontend
		request["apps_subnet_id"], request["proxy_vm_id"] = spec.AppsSubnetID, spec.ProxyVMID
		request["certificate_ref"], request["git_ssh"], request["http_routes"] = spec.CertificateRef, spec.GitSSH, spec.HTTPRoutes
	}
	if method == http.MethodPost {
		request["client_token"] = token("project-alb-create", intent)
	} else {
		request["client_token"] = token("project-alb", method, d.Id(), request)
	}
	status, response, err := a.client.Call(ctx, method, path, request)
	// A transport failure can hide a successful PUT. Query only its actor-bound
	// receipt and verify the entire requested image before updating state.
	lostReply := method == http.MethodPut && (status == 0 || status >= 500 || status == 200 && err != nil)
	if lostReply && ctx.Err() == nil {
		status, response, err = a.client.Call(ctx, http.MethodPost, "/v1/project-network-intents/lookup",
			map[string]any{"client_token": request["client_token"]})
	}
	if err != nil || status != 200 {
		return failure(safeHTTP(status))
	}
	var receipt struct {
		Operation operation `json:"operation"`
	}
	if decode(response, &receipt) != nil || !validID.MatchString(receipt.Operation.ID) ||
		receipt.Operation.Kind != "project_network" || receipt.Operation.Status != "succeeded" {
		return diag.Errorf("project ALB operation result unavailable")
	}
	if method == http.MethodDelete {
		status, _, err := a.client.Call(ctx, http.MethodGet, path, nil)
		if err != nil || status != 404 {
			return diag.Errorf("project ALB absence was not confirmed")
		}
		d.SetId("")
		return nil
	}
	desired.Version = version + 1
	if !lostReply {
		record, err := parseProjectALB(response, d.Id())
		if err != nil {
			return failure(err)
		}
		desired.ID = record.ID
		if !reflect.DeepEqual(record, desired) {
			return diag.Errorf("committed project ALB differs from the original intent")
		}
	}
	status, response, err = a.client.Call(ctx, http.MethodGet, projectALBPath+"/"+url.PathEscape(desired.ID), nil)
	if err != nil || status != 200 {
		return failure(safeHTTP(status))
	}
	observed, err := parseProjectALB(response, desired.ID)
	if err != nil || !reflect.DeepEqual(observed, desired) {
		return diag.Errorf("current project ALB differs from the committed intent")
	}
	return setProjectALB(d, a, authority, observed)
}
