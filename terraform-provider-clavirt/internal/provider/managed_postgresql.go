package provider

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const managedPostgreSQLPath = "/v1/project-managed-postgresql"
const managedPostgreSQLKind = "project_managed_postgresql"

type managedPostgreSQLMember struct {
	VCPU        int `json:"vcpu"`
	MemoryMiB   int `json:"memory_mib"`
	DataSizeGiB int `json:"data_size_gib"`
}

type managedPostgreSQLSettings struct {
	Name                string                  `json:"name"`
	EngineVersion       string                  `json:"engine_version"`
	VPCID               string                  `json:"vpc_id"`
	AppsSubnetID        string                  `json:"apps_subnet_id"`
	DBSubnetID          string                  `json:"db_subnet_id"`
	AppsGroup           string                  `json:"apps_group"`
	DatabaseName        string                  `json:"database_name"`
	AppRole             string                  `json:"app_role"`
	BackupRetentionDays int                     `json:"backup_retention_days"`
	DeletionProtection  bool                    `json:"deletion_protection"`
	Member              managedPostgreSQLMember `json:"member"`
}

type managedPostgreSQLCreate struct {
	managedPostgreSQLSettings
	ClientToken     string `json:"client_token"`
	ExpectedVersion int    `json:"expected_version"`
}

type managedPostgreSQLDatabase struct {
	Name         string `json:"name"`
	Role         string `json:"role"`
	AppsGroup    string `json:"apps_group"`
	AppsSubnetID string `json:"apps_subnet_id"`
}

type managedPostgreSQLMetadata struct {
	managedPostgreSQLSettings
	CARef              string                     `json:"ca_ref"`
	CredentialRef      string                     `json:"credential_ref"`
	AdditionalDatabase *managedPostgreSQLDatabase `json:"-"`
}

func managedPostgreSQLResource() *schema.Resource {
	fields := map[string]*schema.Schema{
		"name":                  {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringLenBetween(1, 63)},
		"intent_id":             {Type: schema.TypeString, Optional: true, Computed: true, ValidateFunc: validation.StringLenBetween(1, 128)},
		"engine_version":        {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringInSlice([]string{"17"}, false)},
		"backup_retention_days": {Type: schema.TypeInt, Required: true, ValidateFunc: validation.IntBetween(1, 65535)},
		"deletion_protection":   {Type: schema.TypeBool, Optional: true, Default: true},
		"member": {Type: schema.TypeList, Required: true, MinItems: 1, MaxItems: 1, Elem: &schema.Resource{
			Schema: map[string]*schema.Schema{
				"vcpu":          {Type: schema.TypeInt, Required: true, ValidateFunc: validation.IntAtLeast(1)},
				"memory_mib":    {Type: schema.TypeInt, Required: true, ValidateFunc: validation.IntAtLeast(1)},
				"data_size_gib": {Type: schema.TypeInt, Required: true, ValidateFunc: validation.IntAtLeast(1)},
			},
		}},
		"version": {Type: schema.TypeInt, Computed: true},
		"port":    {Type: schema.TypeInt, Computed: true},
	}
	for _, key := range []string{"vpc_id", "apps_subnet_id", "db_subnet_id", "apps_group"} {
		fields[key] = &schema.Schema{Type: schema.TypeString, Required: true, ValidateFunc: validation.StringMatch(validID, "stable project value required")}
	}
	identifier := regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	for _, key := range []string{"database_name", "app_role"} {
		fields[key] = &schema.Schema{Type: schema.TypeString, Required: true, ValidateFunc: validation.StringMatch(identifier, "PostgreSQL identifier required")}
	}
	databaseName := regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,62}$`)
	fields["additional_database"] = &schema.Schema{Type: schema.TypeList, Optional: true, MaxItems: 1, Elem: &schema.Resource{
		Schema: map[string]*schema.Schema{
			"name":           {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringMatch(databaseName, "PostgreSQL identifier required")},
			"role":           {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringMatch(identifier, "PostgreSQL identifier required")},
			"apps_group":     {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringMatch(validID, "stable project value required")},
			"apps_subnet_id": {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringMatch(validID, "stable project value required")},
		},
	}}
	for _, key := range []string{"api_endpoint", netAuthority, "endpoint", "ca_ref", "secret_ref", "primary_vm_id", "standby_vm_id"} {
		fields[key] = &schema.Schema{Type: schema.TypeString, Computed: true}
	}
	return &schema.Resource{
		Schema:        fields,
		CreateContext: createManagedPostgreSQL,
		ReadContext:   readManagedPostgreSQL,
		UpdateContext: updateManagedPostgreSQL,
		DeleteContext: deleteManagedPostgreSQL,
		Timeouts:      &schema.ResourceTimeout{Create: schema.DefaultTimeout(6 * time.Minute)},
		Importer:      &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext},
		CustomizeDiff: func(_ context.Context, d *schema.ResourceDiff, _ any) error {
			before, after := d.GetChange("additional_database")
			if len(after.([]any)) != 0 && !d.Get("deletion_protection").(bool) {
				return fmt.Errorf("an additional database requires cluster deletion protection")
			}
			if d.HasChange("additional_database") && (d.Id() == "" || len(before.([]any)) != 0 ||
				len(after.([]any)) != 1 || d.HasChange("deletion_protection") || !d.Get("deletion_protection").(bool)) {
				return fmt.Errorf("additional_database can only be added once to an existing protected managed PostgreSQL cluster")
			}
			if d.Id() == "" {
				if d.NewValueKnown("intent_id") && d.Get("intent_id").(string) == "" {
					return fmt.Errorf("new managed PostgreSQL cluster requires a unique intent_id")
				}
				if d.NewValueKnown("deletion_protection") && !d.Get("deletion_protection").(bool) {
					return fmt.Errorf("a new managed PostgreSQL cluster requires deletion protection")
				}
				return nil
			}
			for _, key := range []string{"name", "intent_id", "engine_version", "vpc_id", "apps_subnet_id", "db_subnet_id",
				"apps_group", "database_name", "app_role", "backup_retention_days", "member"} {
				if d.HasChange(key) {
					return fmt.Errorf("managed PostgreSQL %s is immutable", key)
				}
			}
			return nil
		},
	}
}

func managedPostgreSQLDesired(d *schema.ResourceData) managedPostgreSQLSettings {
	member := d.Get("member").([]any)[0].(map[string]any)
	return managedPostgreSQLSettings{
		Name: d.Get("name").(string), EngineVersion: d.Get("engine_version").(string),
		VPCID: d.Get("vpc_id").(string), AppsSubnetID: d.Get("apps_subnet_id").(string),
		DBSubnetID: d.Get("db_subnet_id").(string), AppsGroup: d.Get("apps_group").(string),
		DatabaseName: d.Get("database_name").(string), AppRole: d.Get("app_role").(string),
		BackupRetentionDays: d.Get("backup_retention_days").(int), DeletionProtection: d.Get("deletion_protection").(bool),
		Member: managedPostgreSQLMember{VCPU: member["vcpu"].(int), MemoryMiB: member["memory_mib"].(int), DataSizeGiB: member["data_size_gib"].(int)},
	}
}

func getManagedPostgreSQL(ctx context.Context, a *api, id string) (projectPostgreSQL, managedPostgreSQLMetadata, int, error) {
	var record projectPostgreSQL
	var result struct {
		Managed managedPostgreSQLMetadata `json:"managed"`
		Cluster struct {
			AdditionalDatabase *managedPostgreSQLDatabase `json:"additional_database"`
		} `json:"cluster"`
	}
	if !validID.MatchString(id) {
		return record, result.Managed, 0, fmt.Errorf("stable managed PostgreSQL cluster ID required")
	}
	status, response, err := a.client.Call(ctx, http.MethodGet, projectPostgreSQLPath+"/"+url.PathEscape(id), nil)
	if err != nil {
		return record, result.Managed, 0, safeHTTP(status)
	}
	if status != http.StatusOK {
		return record, result.Managed, status, safeHTTP(status)
	}
	record, err = parseProjectPostgreSQL(response, id)
	if err != nil || decode(response, &result) != nil || result.Managed.Name != record.Name ||
		result.Managed.VPCID != record.Spec["vpc_id"] || result.Managed.AppsSubnetID != record.Spec["apps_subnet_id"] ||
		result.Managed.DBSubnetID != record.Spec["db_subnet_id"] || result.Managed.AppsGroup != record.Spec["apps_group"] ||
		result.Managed.EngineVersion != "17" || result.Managed.CredentialRef != record.Spec["credential_ref"] ||
		!validID.MatchString(result.Managed.CARef) || !validID.MatchString(result.Managed.CredentialRef) ||
		net.ParseIP(record.Spec["write_ip"]).To4() == nil {
		return record, result.Managed, status, fmt.Errorf("managed PostgreSQL identity or connection metadata differs")
	}
	result.Managed.AdditionalDatabase = result.Cluster.AdditionalDatabase
	return record, result.Managed, status, nil
}

func setManagedPostgreSQL(d *schema.ResourceData, a *api, authority string, record projectPostgreSQL, observed managedPostgreSQLMetadata) diag.Diagnostics {
	values := map[string]any{
		"name": record.Name, "engine_version": observed.EngineVersion, "version": record.Version,
		"vpc_id": observed.VPCID, "apps_subnet_id": observed.AppsSubnetID, "db_subnet_id": observed.DBSubnetID,
		"apps_group": observed.AppsGroup, "database_name": observed.DatabaseName, "app_role": observed.AppRole,
		"backup_retention_days": observed.BackupRetentionDays, "deletion_protection": observed.DeletionProtection,
		"member":       []any{map[string]any{"vcpu": observed.Member.VCPU, "memory_mib": observed.Member.MemoryMiB, "data_size_gib": observed.Member.DataSizeGiB}},
		"api_endpoint": a.client.BaseURL, netAuthority: authority, "endpoint": record.Spec["write_ip"], "port": 5432,
		"ca_ref": observed.CARef, "secret_ref": observed.CredentialRef,
		"primary_vm_id": record.Spec["primary_vm_id"], "standby_vm_id": record.Spec["standby_vm_id"],
	}
	var databases []any
	if database := observed.AdditionalDatabase; database != nil {
		databases = []any{map[string]any{"name": database.Name, "role": database.Role, "apps_group": database.AppsGroup, "apps_subnet_id": database.AppsSubnetID}}
	}
	values["additional_database"] = databases
	for key, value := range values {
		if err := d.Set(key, value); err != nil {
			return failure(err)
		}
	}
	d.SetId(record.ID)
	return nil
}

func readManagedPostgreSQL(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	a := meta.(*api)
	authority, err := a.networkAuthority(ctx, d)
	if err != nil {
		return failure(err)
	}
	record, observed, status, err := getManagedPostgreSQL(ctx, a, d.Id())
	if status == http.StatusNotFound && d.Get(netAuthority).(string) != "" {
		d.SetId("")
		return nil
	}
	if err != nil {
		return failure(err)
	}
	if prior := d.Get("vpc_id").(string); prior != "" && prior != observed.VPCID {
		return diag.Errorf("managed PostgreSQL VPC changed")
	}
	return setManagedPostgreSQL(d, a, authority, record, observed)
}

type managedPostgreSQLReceipt struct {
	Contract  string    `json:"intent_lookup_contract"`
	Operation operation `json:"operation"`
	ClusterID string    `json:"cluster_id"`
	Error     struct {
		Code string `json:"code"`
	} `json:"error"`
}

func lookupManagedPostgreSQL(ctx context.Context, a *api, request managedPostgreSQLCreate) (managedPostgreSQLReceipt, bool, error) {
	var result managedPostgreSQLReceipt
	status, response, err := a.client.Call(ctx, http.MethodPost, "/v1/operations/lookup", map[string]any{
		"op_type": managedPostgreSQLKind, "request": request,
	})
	if err != nil || decode(response, &result) != nil || result.Contract != "v1" {
		return result, false, safeHTTP(status)
	}
	if status == http.StatusNotFound && result.Error.Code == "not_found" {
		return result, false, nil
	}
	if status != http.StatusOK || result.Operation.Kind != managedPostgreSQLKind || !validID.MatchString(result.Operation.ID) {
		return result, false, safeHTTP(status)
	}
	return result, true, nil
}

func createManagedPostgreSQL(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	a := meta.(*api)
	ctx, cancel := context.WithTimeout(ctx, d.Timeout(schema.TimeoutCreate))
	defer cancel()
	authority, err := a.networkAuthority(ctx, d)
	if err != nil {
		return failure(err)
	}
	intent := d.Get("intent_id").(string)
	if intent == "" || len(d.Get("member").([]any)) != 1 || !d.Get("deletion_protection").(bool) ||
		len(d.Get("additional_database").([]any)) != 0 {
		return diag.Errorf("new managed PostgreSQL cluster needs an original intent_id, member profile and deletion protection")
	}
	settings := managedPostgreSQLDesired(d)
	request := managedPostgreSQLCreate{managedPostgreSQLSettings: settings, ClientToken: token(managedPostgreSQLKind, intent)}
	receipt, found, err := lookupManagedPostgreSQL(ctx, a, request)
	if err != nil {
		return failure(err)
	}
	if !found || receipt.Operation.Status == "pending" || receipt.Operation.Status == "running" {
		_, _, _ = callManagedPostgreSQLOperation(ctx, a, http.MethodPost, managedPostgreSQLPath, request)
		priorID := receipt.Operation.ID
		receipt, found, err = lookupManagedPostgreSQL(ctx, a, request)
		if err != nil || !found || (priorID != "" && receipt.Operation.ID != priorID) {
			return diag.Errorf("managed PostgreSQL outcome unavailable. Retain the original intent")
		}
	}
	if receipt.Operation.Status != "succeeded" || !validID.MatchString(receipt.ClusterID) {
		return diag.Errorf("original managed PostgreSQL operation has not confirmed publication")
	}
	record, observed, _, err := getManagedPostgreSQL(ctx, a, receipt.ClusterID)
	if err != nil {
		return failure(err)
	}
	if observed.managedPostgreSQLSettings != settings {
		return diag.Errorf("managed PostgreSQL publication differs from original intent")
	}
	return setManagedPostgreSQL(d, a, authority, record, observed)
}

func updateManagedPostgreSQL(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	a := meta.(*api)
	authority, err := a.networkAuthority(ctx, d)
	if err != nil {
		return failure(err)
	}
	version := plannedVersion(d)
	if !validID.MatchString(d.Id()) || version < 1 {
		return diag.Errorf("managed PostgreSQL update requires the current ID and version")
	}
	if d.HasChange("additional_database") {
		return addManagedPostgreSQLDatabase(ctx, d, a, authority, version)
	}
	if !d.HasChange("deletion_protection") {
		return diag.Errorf("managed PostgreSQL update requires a protection change or new database")
	}
	desired := managedPostgreSQLDesired(d)
	path := managedPostgreSQLPath + "/" + url.PathEscape(d.Id())
	request := map[string]any{"vpc_id": desired.VPCID, "expected_version": version,
		"deletion_protection": desired.DeletionProtection,
		"client_token":        token(managedPostgreSQLKind, "protection", d.Id(), version, desired.DeletionProtection)}
	if err := changeManagedPostgreSQLPublication(ctx, a, http.MethodPatch, path, request); err != nil {
		return failure(err)
	}
	record, observed, _, err := getManagedPostgreSQL(ctx, a, d.Id())
	if err != nil || record.Version != version+1 || observed.managedPostgreSQLSettings != desired {
		return diag.Errorf("managed PostgreSQL protection update has no matching readback")
	}
	return setManagedPostgreSQL(d, a, authority, record, observed)
}

func addManagedPostgreSQLDatabase(ctx context.Context, d *schema.ResourceData, a *api, authority string, version int) diag.Diagnostics {
	before, after := d.GetChange("additional_database")
	if len(before.([]any)) != 0 || len(after.([]any)) != 1 ||
		d.HasChange("deletion_protection") || !d.Get("deletion_protection").(bool) {
		return diag.Errorf("additional database requires a protected cluster with no prior additional database")
	}
	fields := after.([]any)[0].(map[string]any)
	database := managedPostgreSQLDatabase{Name: fields["name"].(string), Role: fields["role"].(string), AppsGroup: fields["apps_group"].(string), AppsSubnetID: fields["apps_subnet_id"].(string)}
	request := map[string]any{
		"vpc_id": d.Get("vpc_id").(string), "expected_version": version, "additional_database": database,
		"client_token": token(managedPostgreSQLKind, "add-database", d.Id(), version, database.Name, database.Role, database.AppsGroup, database.AppsSubnetID),
	}
	lookup := func() (operation, bool, error) {
		var receipt managedPostgreSQLReceipt
		status, response, err := a.client.Call(ctx, http.MethodPost, "/v1/operations/lookup", map[string]any{
			"op_type": "managed_postgresql_add_database", "cluster_id": d.Id(), "request": request,
		})
		if err != nil || decode(response, &receipt) != nil || receipt.Contract != "v1" {
			return operation{}, false, safeHTTP(status)
		}
		if status == http.StatusNotFound && receipt.Error.Code == "not_found" {
			return operation{}, false, nil
		}
		if status != http.StatusOK || !validID.MatchString(receipt.Operation.ID) || receipt.Operation.Kind != "project_network" {
			return operation{}, false, safeHTTP(status)
		}
		return receipt.Operation, true, nil
	}
	op, found, err := lookup()
	if err != nil {
		return failure(err)
	}
	if !found || op.Status == "pending" || op.Status == "running" {
		path := managedPostgreSQLPath + "/" + url.PathEscape(d.Id()) + "/databases"
		submit, cancel := context.WithTimeout(ctx, 150*time.Second)
		_, _, _ = callManagedPostgreSQLOperation(submit, a, http.MethodPost, path, request)
		cancel()
		priorID := op.ID
		op, found, err = lookup()
		if err != nil || !found || priorID != "" && priorID != op.ID {
			return diag.Errorf("additional PostgreSQL database outcome unavailable. Retain the original intent")
		}
	}
	if op.Status != "succeeded" {
		return diag.Errorf("original additional PostgreSQL database operation has not confirmed publication")
	}
	record, observed, _, err := getManagedPostgreSQL(ctx, a, d.Id())
	if err != nil || record.Version != version+1 || observed.managedPostgreSQLSettings != managedPostgreSQLDesired(d) ||
		observed.AdditionalDatabase == nil || *observed.AdditionalDatabase != database {
		return diag.Errorf("additional PostgreSQL database has no exact cluster readback")
	}
	return setManagedPostgreSQL(d, a, authority, record, observed)
}

func deleteManagedPostgreSQL(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	a := meta.(*api)
	if _, err := a.networkAuthority(ctx, d); err != nil {
		return failure(err)
	}
	if !validID.MatchString(d.Id()) || plannedVersion(d) < 1 || d.Get("deletion_protection").(bool) {
		return diag.Errorf("managed PostgreSQL removal requires the current ID and version after a separate protection update")
	}
	version := plannedVersion(d)
	path := managedPostgreSQLPath + "/" + url.PathEscape(d.Id())
	request := map[string]any{"vpc_id": d.Get("vpc_id").(string), "expected_version": version,
		"client_token": token(managedPostgreSQLKind, "remove", d.Id(), version)}
	if err := changeManagedPostgreSQLPublication(ctx, a, http.MethodDelete, path, request); err != nil {
		return failure(err)
	}
	status, _, err := a.client.Call(ctx, http.MethodGet, projectPostgreSQLPath+"/"+url.PathEscape(d.Id()), nil)
	if err != nil || status != http.StatusNotFound {
		return diag.Errorf("managed PostgreSQL publication absence was not confirmed")
	}
	d.SetId("")
	return nil
}

func changeManagedPostgreSQLPublication(ctx context.Context, a *api, method, path string, request map[string]any) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	status, response, err := callManagedPostgreSQLOperation(ctx, a, method, path, request)
	if err != nil || status != http.StatusOK {
		return safeHTTP(status)
	}
	var result struct {
		Operation operation `json:"operation"`
	}
	if decode(response, &result) != nil || !validID.MatchString(result.Operation.ID) ||
		result.Operation.Kind != "project_network" || result.Operation.Status != "succeeded" {
		return fmt.Errorf("managed PostgreSQL publication change has no confirmed operation")
	}
	return nil
}

func callManagedPostgreSQLOperation(ctx context.Context, a *api, method, path string, request any) (int, any, error) {
	client := *a.client
	// The operation context supplies the deadline while preserving TLS and redirect policy.
	transport := *client.HTTPClient
	transport.Timeout = 0
	client.HTTPClient = &transport
	return client.Call(ctx, method, path, request)
}
