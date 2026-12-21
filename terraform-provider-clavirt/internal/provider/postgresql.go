package provider

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const projectPostgreSQLPath = "/v1/project-postgresql"

var postgreSQLSpecFields = [...]string{
	"vpc_id", "apps_subnet_id", "db_subnet_id", "apps_group", "primary_vm_id", "standby_vm_id",
	"write_ip", "system_identifier", "credential_ref",
}

type projectPostgreSQL struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Version int               `json:"version"`
	Spec    map[string]string `json:"spec"`
}

func postgreSQLResource() *schema.Resource {
	fields := map[string]*schema.Schema{
		"name":         {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringLenBetween(1, 63)},
		"intent_id":    {Type: schema.TypeString, Optional: true, Computed: true, ValidateFunc: validation.StringLenBetween(1, 128)},
		"version":      {Type: schema.TypeInt, Computed: true},
		"api_endpoint": {Type: schema.TypeString, Computed: true},
		netAuthority:   {Type: schema.TypeString, Computed: true},
	}
	for _, key := range postgreSQLSpecFields {
		fields[key] = &schema.Schema{Type: schema.TypeString, Required: true,
			ValidateFunc: validation.StringMatch(validID, "stable project value required")}
	}
	fields["write_ip"].ValidateFunc = validation.IsIPv4Address
	fields["system_identifier"].ValidateFunc = validation.StringMatch(regexp.MustCompile(`^[1-9][0-9]{0,19}$`), "PostgreSQL system identifier required")
	fields["credential_ref"].Description = "Name of a credential prepared in the PostgreSQL guests. Terraform stores the reference only."
	fields["primary_vm_id"].Description = "Active PostgreSQL member. Explicitly swapping both VM IDs requests fenced promotion."
	r := &schema.Resource{
		Schema: fields,
		CustomizeDiff: func(_ context.Context, d *schema.ResourceDiff, _ any) error {
			if d.Id() == "" {
				if d.NewValueKnown("intent_id") && d.Get("intent_id").(string) == "" {
					return fmt.Errorf("new PostgreSQL cluster requires an explicit unique intent_id")
				}
				return nil
			}
			for _, key := range []string{"intent_id", "vpc_id", "apps_subnet_id", "db_subnet_id", "apps_group",
				"write_ip", "system_identifier", "credential_ref"} {
				if d.HasChange(key) {
					return fmt.Errorf("PostgreSQL cluster %s is immutable", key)
				}
			}
			if d.HasChange("primary_vm_id") || d.HasChange("standby_vm_id") {
				oldPrimary, newPrimary := d.GetChange("primary_vm_id")
				oldStandby, newStandby := d.GetChange("standby_vm_id")
				if d.NewValueKnown("primary_vm_id") && d.NewValueKnown("standby_vm_id") &&
					(oldPrimary != newStandby || oldStandby != newPrimary) {
					return fmt.Errorf("manual PostgreSQL promotion requires explicitly swapping the two existing VM IDs")
				}
			}
			return nil
		},
		ReadContext: readProjectPostgreSQL,
		Importer: &schema.ResourceImporter{StateContext: func(_ context.Context, d *schema.ResourceData, _ any) ([]*schema.ResourceData, error) {
			if !validID.MatchString(d.Id()) {
				return nil, fmt.Errorf("import requires a stable PostgreSQL cluster ID")
			}
			return []*schema.ResourceData{d}, d.Set("intent_id", token("postgresql-import", d.Id()))
		}},
	}
	r.CreateContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		return changeProjectPostgreSQL(ctx, d, meta.(*api), http.MethodPost)
	}
	r.UpdateContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		return changeProjectPostgreSQL(ctx, d, meta.(*api), http.MethodPut)
	}
	r.DeleteContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		return changeProjectPostgreSQL(ctx, d, meta.(*api), http.MethodDelete)
	}
	return r
}

func parseProjectPostgreSQL(response any, expectedID string) (projectPostgreSQL, error) {
	var result struct {
		Cluster projectPostgreSQL `json:"cluster"`
	}
	if err := decode(response, &result); err != nil {
		return result.Cluster, err
	}
	record := result.Cluster
	if !validID.MatchString(record.ID) || record.Version < 1 || (expectedID != "" && expectedID != record.ID) ||
		len(record.Spec) != len(postgreSQLSpecFields) {
		return record, fmt.Errorf("project PostgreSQL identity or version differs")
	}
	for _, key := range postgreSQLSpecFields {
		if !validID.MatchString(record.Spec[key]) {
			return record, fmt.Errorf("project PostgreSQL spec is incomplete")
		}
	}
	return record, nil
}

func setProjectPostgreSQL(d *schema.ResourceData, a *api, authority string, record projectPostgreSQL) diag.Diagnostics {
	for _, key := range postgreSQLSpecFields {
		if err := d.Set(key, record.Spec[key]); err != nil {
			return failure(err)
		}
	}
	fields := map[string]any{"name": record.Name, "version": record.Version, "api_endpoint": a.client.BaseURL, netAuthority: authority}
	for key, value := range fields {
		if err := d.Set(key, value); err != nil {
			return failure(err)
		}
	}
	d.SetId(record.ID)
	return nil
}

func readProjectPostgreSQL(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	if !validID.MatchString(d.Id()) {
		return diag.Errorf("read requires a stable PostgreSQL cluster ID")
	}
	a := meta.(*api)
	authority, err := a.networkAuthority(ctx, d)
	if err != nil {
		return failure(err)
	}
	status, response, err := a.client.Call(ctx, http.MethodGet, projectPostgreSQLPath+"/"+url.PathEscape(d.Id()), nil)
	if err == nil && status == 404 && d.Get(netAuthority).(string) != "" {
		d.SetId("")
		return nil
	}
	if err != nil || status != 200 {
		return failure(safeHTTP(status))
	}
	record, err := parseProjectPostgreSQL(response, d.Id())
	if err != nil {
		return failure(err)
	}
	if previous := d.Get("vpc_id").(string); previous != "" && previous != record.Spec["vpc_id"] {
		return diag.Errorf("PostgreSQL cluster VPC changed")
	}
	return setProjectPostgreSQL(d, a, authority, record)
}

func changeProjectPostgreSQL(ctx context.Context, d *schema.ResourceData, a *api, method string) diag.Diagnostics {
	authority, err := a.networkAuthority(ctx, d)
	if err != nil {
		return failure(err)
	}
	path := projectPostgreSQLPath
	version := plannedVersion(d)
	intent := d.Get("intent_id").(string)
	if method == http.MethodPost {
		if intent == "" {
			return diag.Errorf("new PostgreSQL cluster requires an explicit unique intent_id")
		}
	} else {
		if !validID.MatchString(d.Id()) || version < 1 {
			return diag.Errorf("PostgreSQL mutation requires a stable ID and version")
		}
		path += "/" + url.PathEscape(d.Id())
	}
	if !validID.MatchString(d.Get("vpc_id").(string)) {
		return diag.Errorf("PostgreSQL mutation requires a stable VPC ID")
	}
	wanted := make(map[string]string, len(postgreSQLSpecFields))
	request := map[string]any{"expected_version": version, "vpc_id": d.Get("vpc_id").(string)}
	name := d.Get("name").(string)
	if method != http.MethodDelete {
		request["name"] = name
		for _, key := range postgreSQLSpecFields {
			wanted[key] = d.Get(key).(string)
			request[key] = wanted[key]
		}
	}
	if method == http.MethodPost {
		request["client_token"] = token("project-postgresql-create", intent)
	} else {
		request["client_token"] = token("project-postgresql", method, d.Id(), request)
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
		return diag.Errorf("PostgreSQL operation result unavailable")
	}
	if method == http.MethodDelete {
		status, _, err := a.client.Call(ctx, http.MethodGet, path, nil)
		if err != nil || status != 404 {
			return diag.Errorf("PostgreSQL publication absence was not confirmed")
		}
		d.SetId("")
		return nil
	}
	committed, err := parseProjectPostgreSQL(response, d.Id())
	if err != nil || committed.Name != name || committed.Version != version+1 || !maps.Equal(committed.Spec, wanted) {
		return diag.Errorf("committed PostgreSQL cluster differs from the original intent")
	}
	status, response, err = a.client.Call(ctx, http.MethodGet, projectPostgreSQLPath+"/"+url.PathEscape(committed.ID), nil)
	if err != nil || status != 200 {
		return failure(safeHTTP(status))
	}
	observed, err := parseProjectPostgreSQL(response, committed.ID)
	if err != nil || observed.Name != committed.Name || observed.Version != committed.Version || !maps.Equal(observed.Spec, committed.Spec) {
		return diag.Errorf("observed PostgreSQL cluster differs from the original intent")
	}
	return setProjectPostgreSQL(d, a, authority, committed)
}
