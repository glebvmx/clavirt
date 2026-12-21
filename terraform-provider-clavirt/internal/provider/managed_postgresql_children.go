package provider

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/glebvmx/clavirt/internal/apiclient"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func managedPostgreSQLChildResource(kind string) *schema.Resource {
	required := func() *schema.Schema {
		return &schema.Schema{Type: schema.TypeString, Required: true, ForceNew: true}
	}
	fields := map[string]*schema.Schema{
		"cluster_id": required(), "name": required(), "intent_id": required(),
		"api_endpoint": {Type: schema.TypeString, Computed: true},
		netAuthority:   {Type: schema.TypeString, Computed: true},
	}
	if kind == "database" {
		fields["owner"], fields["apps_group"], fields["apps_subnet_id"] = required(), required(), required()
	}
	read := func(ctx context.Context, a *api, clusterID, name string) (apiclient.ManagedPostgreSQLChildRead, int, error) {
		var result apiclient.ManagedPostgreSQLChildRead
		path := apiclient.ManagedPostgreSQLChildrenPath(clusterID, kind)
		if name != "" {
			path += "/" + name
		}
		status, body, err := a.client.Call(ctx, http.MethodGet, path, nil)
		if err != nil || status != http.StatusOK {
			return result, status, safeHTTP(status)
		}
		if decode(body, &result) != nil || result.ClusterID != clusterID || result.Version < 1 || !validID.MatchString(result.VPCID) {
			return result, status, fmt.Errorf("managed PostgreSQL child response has a different cluster identity")
		}
		return result, status, nil
	}
	child := func(result apiclient.ManagedPostgreSQLChildRead) apiclient.ManagedPostgreSQLChild {
		if kind == "user" {
			return result.User
		}
		return result.Database
	}
	validate := func(clusterID, name string) error {
		if !apiclient.ManagedPostgreSQLClusterID.MatchString(clusterID) || !apiclient.ManagedPostgreSQLChildName.MatchString(name) {
			return fmt.Errorf("managed PostgreSQL requires a cluster ID and a valid child name")
		}
		return nil
	}
	marshal := func(d *schema.ResourceData) apiclient.ManagedPostgreSQLChild {
		value := apiclient.ManagedPostgreSQLChild{Name: d.Get("name").(string), IntentID: d.Get("intent_id").(string)}
		if kind == "database" {
			value.Owner, value.AppsGroup, value.AppsSubnetID = d.Get("owner").(string), d.Get("apps_group").(string), d.Get("apps_subnet_id").(string)
		}
		return value
	}
	set := func(d *schema.ResourceData, a *api, authority, clusterID string, value apiclient.ManagedPostgreSQLChild) diag.Diagnostics {
		properties := map[string]string{
			"cluster_id": clusterID, "name": value.Name, "intent_id": value.IntentID,
			"api_endpoint": a.client.BaseURL, netAuthority: authority,
		}
		if kind == "database" {
			properties["owner"], properties["apps_group"], properties["apps_subnet_id"] = value.Owner, value.AppsGroup, value.AppsSubnetID
		}
		for key, val := range properties {
			if err := d.Set(key, val); err != nil {
				return failure(err)
			}
		}
		d.SetId(clusterID + ":" + value.Name)
		return nil
	}
	r := &schema.Resource{Schema: fields}
	r.ReadContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		clusterID, name, _ := strings.Cut(d.Id(), ":")
		if err := validate(clusterID, name); err != nil {
			return failure(err)
		}
		a := meta.(*api)
		authority, err := a.networkAuthority(ctx, d)
		if err != nil {
			return failure(err)
		}
		found, _, err := read(ctx, a, clusterID, name)
		if err != nil {
			return failure(err)
		}
		value := child(found)
		if value.Name != name || value.IntentID == "" {
			return diag.Errorf("managed PostgreSQL child is absent or already managed by the cluster resource")
		}
		return set(d, a, authority, clusterID, value)
	}
	r.CreateContext = func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		clusterID, desired := d.Get("cluster_id").(string), marshal(d)
		if err := validate(clusterID, desired.Name); err != nil {
			return failure(err)
		}
		a := meta.(*api)
		authority, err := a.networkAuthority(ctx, d)
		if err != nil {
			return failure(err)
		}
		found, status, err := read(ctx, a, clusterID, desired.Name)
		if err == nil {
			if child(found) != desired {
				return diag.Errorf("existing managed PostgreSQL child belongs to a different intent")
			}
			return set(d, a, authority, clusterID, desired)
		}
		if status != http.StatusNotFound {
			return failure(err)
		}
		cluster, _, err := read(ctx, a, clusterID, "")
		if err != nil {
			return failure(err)
		}
		request := map[string]any{
			"vpc_id": cluster.VPCID, "expected_version": cluster.Version, kind: desired,
			"client_token": token("managed-postgresql-child", clusterID, kind, desired.IntentID, desired.Name),
		}
		if _, _, err := apiclient.CreateManagedPostgreSQLChild(ctx, a.client, clusterID, kind, request); err != nil {
			return failure(err)
		}
		found, _, err = read(ctx, a, clusterID, desired.Name)
		if err != nil || child(found) != desired {
			return diag.Errorf("managed PostgreSQL child lacks exact readback")
		}
		return set(d, a, authority, clusterID, desired)
	}
	r.DeleteContext = func(context.Context, *schema.ResourceData, any) diag.Diagnostics {
		return diag.Errorf("managed PostgreSQL child deletion is protected")
	}
	r.Importer = &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext}
	return r
}
