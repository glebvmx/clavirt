package provider

import (
	"context"
	"fmt"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
)

func vmFields() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		"ip":                    {Type: schema.TypeString, Optional: true, Computed: true},
		"mac":                   {Type: schema.TypeString, Optional: true, Computed: true},
		"vcpus":                 {Type: schema.TypeInt, Optional: true, Computed: true, ValidateFunc: validation.IntAtLeast(0)},
		"memory_mb":             {Type: schema.TypeInt, Optional: true, Computed: true, ValidateFunc: validation.IntAtLeast(0)},
		"disk_gb":               {Type: schema.TypeInt, Optional: true, Computed: true, ValidateFunc: validation.IntAtLeast(0)},
		"data_disk_gb":          {Type: schema.TypeInt, Optional: true, Computed: true, ValidateFunc: validation.IntAtLeast(0)},
		"dns_servers":           {Type: schema.TypeList, Optional: true, Computed: true, MaxItems: 4, Elem: &schema.Schema{Type: schema.TypeString}},
		"ssh_authorized_keys":   {Type: schema.TypeList, Optional: true, Computed: true, MaxItems: 16, Elem: &schema.Schema{Type: schema.TypeString}},
		"name":                  {Type: schema.TypeString, Optional: true, Computed: true, ValidateFunc: validation.StringLenBetween(1, 128)},
		"image_digest":          {Type: schema.TypeString, Optional: true, Computed: true},
		"config_hash":           {Type: schema.TypeString, Optional: true, Computed: true},
		"power_state":           {Type: schema.TypeString, Optional: true, Computed: true, ValidateFunc: validation.StringInSlice([]string{"running", "stopped"}, false)},
		"backend_state":         {Type: schema.TypeString, Computed: true, Description: "Backend journal lifecycle state; not guest/application availability."},
		"version":               {Type: schema.TypeInt, Computed: true},
		"data_protected":        {Type: schema.TypeBool, Optional: true, Computed: true},
		"data_volume_count":     {Type: schema.TypeInt, Computed: true},
		"quarantine_started_at": {Type: schema.TypeFloat, Computed: true},
		"node_id":               {Type: schema.TypeString, Computed: true},
		"libvirt_uuid":          {Type: schema.TypeString, Computed: true},
		"subnet_id":             {Type: schema.TypeString, Optional: true, Computed: true},
		"api_endpoint":          {Type: schema.TypeString, Computed: true, Description: "Authority binding; existing resources never silently move between API endpoints."},
	}
}
func vmResource() *schema.Resource {
	fields := vmFields()
	fields["bridge_port_profile_sha256"] = &schema.Schema{Type: schema.TypeString, Optional: true, ValidateFunc: validation.StringMatch(regexp.MustCompile("^[a-f0-9]{64}$"), "expected owner bridge profile SHA256"), Description: "Owner-approved port set. Change only in a separate plan on a stopped VM with protected DATA."}
	fields["intent_id"] = &schema.Schema{Type: schema.TypeString, Optional: true, Computed: true, ValidateFunc: validation.StringLenBetween(1, 128), Description: "Explicit immutable unique creation intent. Required for new VM creation. Imports use a deterministic local binding, not a new create intent."}
	return &schema.Resource{Schema: fields, CreateContext: createVM, ReadContext: readVM, UpdateContext: updateVM, DeleteContext: deleteVM,
		Timeouts: &schema.ResourceTimeout{Create: schema.DefaultTimeout(3 * time.Minute), Read: schema.DefaultTimeout(30 * time.Second), Update: schema.DefaultTimeout(2 * time.Minute), Delete: schema.DefaultTimeout(3 * time.Minute)},
		Importer: &schema.ResourceImporter{StateContext: func(ctx context.Context, d *schema.ResourceData, meta any) ([]*schema.ResourceData, error) {
			if !validID.MatchString(d.Id()) {
				return nil, fmt.Errorf("import requires one stable VM ID")
			}
			d.Set("intent_id", token("import", d.Id()))
			d.Set("api_endpoint", meta.(*api).client.BaseURL)
			return []*schema.ResourceData{d}, nil
		}},
		CustomizeDiff: func(ctx context.Context, d *schema.ResourceDiff, meta any) error {
			identity := []string{"name", "image_digest", "config_hash", "intent_id"}
			immutable := append(append([]string{}, identity...), "ip", "mac", "subnet_id", "vcpus", "memory_mb", "ssh_authorized_keys", "dns_servers", "data_protected")
			if d.Id() == "" {
				if !d.NewValueKnown("bridge_port_profile_sha256") || d.Get("bridge_port_profile_sha256") != "" {
					return fmt.Errorf("add bridge ports to an existing stopped VM in a separate plan")
				}
				for _, key := range identity {
					if !d.NewValueKnown(key) || d.Get(key).(string) == "" {
						return fmt.Errorf("new VM requires explicit %s; imports need no creation fields", key)
					}
				}
				if err := validateManagedFields(d.Get); err != nil {
					return err
				}
				if d.NewValueKnown("power_state") && d.Get("power_state").(string) == "running" {
					return fmt.Errorf("new VM creation is stopped-only; persist its ID before a separate power update")
				}
				return nil
			}
			for _, key := range immutable {
				if d.HasChange(key) {
					return fmt.Errorf("%s is immutable; automatic replacement is unsupported, retention and the original intent must be preserved", key)
				}
			}
			if d.HasChange("data_disk_gb") {
				old, next := d.GetChange("data_disk_gb")
				if !d.NewValueKnown("data_disk_gb") || old.(int) < 1 || next.(int) <= old.(int) ||
					d.HasChange("power_state") || d.HasChange("disk_gb") || d.HasChange("bridge_port_profile_sha256") ||
					d.Get("power_state") != "running" || d.Get("backend_state") != "active" ||
					d.Get("data_protected") != true || d.Get("data_volume_count") != 1 {
					return fmt.Errorf("grow a single protected DATA disk on a running VM in a separate plan")
				}
				return d.SetNewComputed("version")
			}
			if d.HasChange("bridge_port_profile_sha256") {
				prior, next := d.GetChange("bridge_port_profile_sha256")
				if !d.NewValueKnown("bridge_port_profile_sha256") || prior != "" && next != "" || d.HasChange("disk_gb") || d.HasChange("power_state") || d.Get("power_state") != "stopped" || d.Get("backend_state") != "stopped" || d.Get("data_protected") != true || d.Get("subnet_id") == "" {
					return fmt.Errorf("attach or detach an owner port set separately on a stopped managed VM with protected DATA")
				}
				return d.SetNewComputed("version")
			}
			if d.HasChange("disk_gb") {
				before, after := d.GetChange("disk_gb")
				if !d.NewValueKnown("disk_gb") || before.(int) <= 0 || after.(int) <= before.(int) {
					return fmt.Errorf("disk_gb must grow from the current OS disk size to a known larger size")
				}
				if d.HasChange("power_state") || d.Get("power_state") != "running" {
					return fmt.Errorf("online OS disk growth requires a running VM and a separate power plan")
				}
				return d.SetNewComputed("version")
			}
			if d.HasChange("power_state") {
				if err := d.SetNewComputed("backend_state"); err != nil {
					return err
				}
				return d.SetNewComputed("version")
			}
			return nil
		},
	}
}
func vmDataSource() *schema.Resource {
	fields := vmFields()
	fields["bridge_port_profile_sha256"] = &schema.Schema{Type: schema.TypeString, Computed: true}
	for _, f := range fields {
		f.Optional = false
		f.Computed = true
		f.ValidateFunc = nil
		f.MinItems = 0
		f.MaxItems = 0
	}
	fields["vm_id"] = &schema.Schema{Type: schema.TypeString, Required: true}
	return &schema.Resource{Schema: fields, ReadContext: func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
		a := meta.(*api)
		v, exists, err := a.getVM(ctx, d.Get("vm_id").(string))
		if err != nil {
			return failure(err)
		}
		if !exists {
			return diag.Errorf("VM not found")
		}
		d.SetId(v.ID)
		return setVM(d, a, v)
	}}
}
func bound(d *schema.ResourceData, a *api) error {
	if endpoint := d.Get("api_endpoint").(string); endpoint != "" && endpoint != a.client.BaseURL {
		return fmt.Errorf("existing VM is bound to another API endpoint; explicit separate import/configuration required")
	}
	return nil
}
func setVM(d *schema.ResourceData, a *api, v vm) diag.Diagnostics {
	values := map[string]any{"name": v.Name, "version": v.Version, "backend_state": v.State, "data_protected": v.Protected, "node_id": v.Node, "libvirt_uuid": v.UUID, "api_endpoint": a.client.BaseURL, "power_state": "stopped", "image_digest": "", "config_hash": "", "quarantine_started_at": 0.0}
	if _, ok := d.GetOkExists("bridge_port_profile_sha256"); ok || v.BridgePortHash != "" {
		if v.BridgePortHash != "" {
			values["bridge_port_profile_sha256"] = v.BridgePortHash
		} else {
			values["bridge_port_profile_sha256"] = nil
		}
	}
	if v.State == "active" {
		values["power_state"] = "running"
	}
	if v.QuarantineAt != nil {
		values["quarantine_started_at"] = *v.QuarantineAt
	}
	for _, g := range v.Generations {
		if g.ID == v.ActiveGeneration {
			values["image_digest"] = g.Image
			// The project catalog accepts bare SHA256, while native generations
			// report the same identity with a sha256: prefix. Keep managed state
			// in the catalog representation to avoid an inconsistent create result.
			if v.ManagedContract == "v2-stopped" {
				values["image_digest"] = strings.TrimPrefix(g.Image, "sha256:")
			}
			values["config_hash"] = g.Config
			break
		}
	}
	for key, value := range map[string]any{"ip": v.IP, "mac": v.MAC, "subnet_id": v.SubnetID, "vcpus": v.VCPUs, "memory_mb": v.MemoryMB, "disk_gb": v.DiskGB} {
		if err := d.Set(key, value); err != nil {
			return diag.Errorf("cannot represent VM field %s", key)
		}
	}
	if v.ManagedContract == "v2-stopped" {
		if v.DataDiskGB == nil || v.SSHKeys == nil {
			return diag.Errorf("managed creation metadata incomplete; retain resource ID")
		}
		size := *v.DataDiskGB
		if v.CurrentDataDiskGB != nil {
			size = *v.CurrentDataDiskGB
		}
		d.Set("data_disk_gb", size)
		d.Set("ssh_authorized_keys", v.SSHKeys)
		d.Set("dns_servers", v.DNSServers)
	} else {
		if len(d.Get("ssh_authorized_keys").([]any)) > 0 {
			return diag.Errorf("managed creation metadata unavailable; retain resource ID")
		}
		// Legacy/staff APIs do not report these creation attributes. Known empty
		// values avoid perpetual computed-list diffs; they do not attest guest keys.
		d.Set("data_disk_gb", 0)
		d.Set("ssh_authorized_keys", []string{})
		d.Set("dns_servers", []string{})
	}
	count := 0
	for _, vol := range v.Volumes {
		if vol.Kind == "data" {
			count++
		}
	}
	values["data_volume_count"] = count
	for k, value := range values {
		if err := d.Set(k, value); err != nil {
			return diag.Errorf("cannot represent API VM field %s", k)
		}
	}
	return nil
}
func readVM(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	a := meta.(*api)
	if err := bound(d, a); err != nil {
		return failure(err)
	}
	ctx, cancel := context.WithTimeout(ctx, d.Timeout(schema.TimeoutRead))
	defer cancel()
	v, exists, err := a.getVM(ctx, d.Id())
	if err != nil {
		return failure(err)
	}
	if !exists {
		if a.retireVMIDs[d.Id()] {
			return diag.Errorf("VM retirement requires the original project VM record and retained DATA receipt")
		}
		d.SetId("")
		return nil
	}
	return setVM(d, a, v)
}
func targetState(d *schema.ResourceData) string {
	v, _ := d.Get("power_state").(string)
	return v
}
func createVM(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	a := meta.(*api)
	ctx, cancel := context.WithTimeout(ctx, d.Timeout(schema.TimeoutCreate))
	defer cancel()
	if value, _ := d.Get("power_state").(string); value == "running" {
		return diag.Errorf("new VM creation is stopped-only; a power update requires a persisted VM ID")
	}
	for _, k := range []string{"name", "image_digest", "config_hash", "intent_id"} {
		if d.Get(k).(string) == "" {
			return diag.Errorf("new VM requires explicit %s", k)
		}
	}
	request := map[string]any{"name": d.Get("name"), "image_digest": d.Get("image_digest"), "config_hash": d.Get("config_hash"), "data_protected": false, "client_token": token("create", d.Get("intent_id"))}
	if err := validateManagedFields(d.Get); err != nil {
		return failure(err)
	}
	subnet := d.Get("subnet_id").(string)
	keys := d.Get("ssh_authorized_keys").([]any)
	if managedCreate(d.Get) {
		status, rawMeta, err := a.client.Call(ctx, "GET", "/v1/project", nil)
		meta, ok := rawMeta.(map[string]any)
		if err != nil || status != 200 || !ok || meta["managed_create_contract"] != "v2-stopped" {
			return diag.Errorf("managed native create requires project v2-stopped contract; no write sent")
		}
		if len(keys) == 0 && meta["project_ssh_seed_contract"] != "v1" {
			return diag.Errorf("managed create without individual keys requires the project SSH seed contract; no write sent")
		}
		if servers := d.Get("dns_servers").([]any); len(servers) > 0 {
			if meta["dns_create_contract"] != "v1" {
				return diag.Errorf("backend does not support DNS create contract; no write sent")
			}
			request["dns_servers"] = servers
		}
		for _, key := range []string{"vcpus", "memory_mb", "disk_gb", "data_disk_gb", "data_protected", "ssh_authorized_keys"} {
			request[key] = d.Get(key)
		}
		if subnet != "" {
			if meta["subnet_create_contract"] != "v1-closed" {
				return diag.Errorf("subnet create requires the backend's closed-port contract")
			}
			request["subnet_id"] = subnet
		} else {
			request["ip"], request["mac"] = d.Get("ip"), d.Get("mac")
		}
		request["start_stopped"] = true
	}
	op, err := a.execute(ctx, "create", "", request)
	if err != nil {
		return failure(err)
	}
	v, exists, err := a.getVM(ctx, op.VM)
	if err != nil {
		return failure(err)
	}
	if !exists {
		return diag.Errorf("completed create VM is unavailable; retain original intent")
	}
	if v.State != "stopped" {
		return diag.Errorf("original create is not the supported stopped profile; retain its intent, no automatic power/replacement")
	}
	if v.Name != request["name"] || v.SubnetID != subnet || v.Protected != request["data_protected"].(bool) {
		return diag.Errorf("created VM identity/protection mismatch; no adoption")
	}
	matched := false
	for _, g := range v.Generations {
		image := g.Image
		if v.ManagedContract == "v2-stopped" {
			image = strings.TrimPrefix(image, "sha256:")
		}
		if g.ID == v.ActiveGeneration && image == request["image_digest"] && g.Config == request["config_hash"] {
			matched = true
		}
	}
	if !matched {
		return diag.Errorf("created VM generation differs from original intent; no adoption")
	}
	if requested, ok := request["dns_servers"]; ok {
		servers := requested.([]any)
		if len(servers) != len(v.DNSServers) {
			return diag.Errorf("created VM DNS differs from original intent; no adoption")
		}
		for i, server := range servers {
			if server != v.DNSServers[i] {
				return diag.Errorf("created VM DNS differs from original intent; no adoption")
			}
		}
	}
	d.SetId(v.ID)
	if diags := setVM(d, a, v); diags.HasError() {
		return diags
	}
	return nil
}
func updateVM(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	a := meta.(*api)
	if err := bound(d, a); err != nil {
		return failure(err)
	}
	ctx, cancel := context.WithTimeout(ctx, d.Timeout(schema.TimeoutUpdate))
	defer cancel()
	if d.HasChange("data_disk_gb") {
		before, after := d.GetChange("data_disk_gb")
		return growVMDisk(ctx, d, a, before.(int), after.(int))
	}
	if d.HasChange("bridge_port_profile_sha256") {
		return updateBridgeSet(ctx, d, a)
	}
	if d.HasChange("disk_gb") {
		before, after := d.GetChange("disk_gb")
		return growVMDisk(ctx, d, a, before.(int), after.(int))
	}
	return drive(ctx, d, a, targetState(d))
}
func drive(ctx context.Context, d *schema.ResourceData, a *api, target string) diag.Diagnostics {
	v, exists, err := a.getVM(ctx, d.Id())
	if err != nil {
		return failure(err)
	}
	if !exists {
		return diag.Errorf("VM disappeared before lifecycle action; state retained")
	}
	if v.State != "active" && v.State != "stopped" {
		return diag.Errorf("VM is retained/quarantined or unavailable; automatic recovery is forbidden")
	}
	if v.Version != plannedVersion(d) {
		return diag.Errorf("VM version changed since the Terraform plan; refresh/replan, no lifecycle write")
	}

	if (target == "running" && v.State == "active") || (target == "stopped" && v.State == "stopped") {
		return setVM(d, a, v)
	}
	if target != "running" && target != "stopped" {
		return diag.Errorf("unsupported power_state")
	}
	kind := "stop"
	if target == "running" {
		kind = "start"
	}
	request := map[string]any{"expected_version": v.Version, "client_token": token(kind, v.ID, v.Version)}
	if _, err = a.execute(ctx, kind, v.ID, request); err != nil {
		return failure(err)
	}
	after, exists, err := a.getVM(ctx, v.ID)
	if err != nil {
		return failure(err)
	}
	if !exists {
		return diag.Errorf("VM unavailable after original operation; state retained")
	}
	if diags := setVM(d, a, after); diags.HasError() {
		return diags
	}
	if after.Version <= v.Version || (target == "running" && after.State != "active") || (target == "stopped" && after.State != "stopped") {
		return diag.Errorf("original operation postcheck failed; no retry")
	}
	return nil
}
func deleteVM(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	a := meta.(*api)
	if err := bound(d, a); err != nil {
		return failure(err)
	}
	ctx, cancel := context.WithTimeout(ctx, d.Timeout(schema.TimeoutDelete))
	defer cancel()
	v, exists, err := a.getVM(ctx, d.Id())
	if err != nil {
		return failure(err)
	}
	if !exists {
		if a.retireVMIDs[d.Id()] {
			return diag.Errorf("VM retirement requires the original project VM record and retained DATA receipt")
		}
		d.SetId("")
		return nil
	}
	if a.retireVMIDs[v.ID] {
		return retireVM(ctx, d, a, v)
	}
	if v.Version != plannedVersion(d) {
		return diag.Errorf("VM version changed since the destroy plan; refresh/replan, no lifecycle write")
	}
	if v.Protected {
		return diag.Errorf("backend DATA protection forbids quarantine; VM ID and DATA retained, no automatic unprotect")
	}
	for _, vol := range v.Volumes {
		if vol.Protected {
			return diag.Errorf("backend volume protection forbids quarantine; no automatic unprotect")
		}
		if vol.Kind == "data" && vol.Owner != v.ID {
			return diag.Errorf("DATA ownership is unknown; refusing destroy")
		}
	}
	if v.State != "quarantined" {
		request := map[string]any{"expected_version": v.Version, "client_token": token("quarantine", v.ID, v.Version)}
		if _, err = a.execute(ctx, "quarantine", v.ID, request); err != nil {
			return failure(err)
		}
	}
	after, exists, err := a.getVM(ctx, v.ID)
	if err != nil {
		return failure(err)
	}
	if !exists || after.State != "quarantined" || after.QuarantineAt == nil || *after.QuarantineAt <= 0 || after.Protected != v.Protected {
		return diag.Errorf("retention postcheck failed; resource ID retained, no GC/delete retry")
	}
	for _, vol := range after.Volumes {
		if vol.Kind == "data" && vol.Owner != v.ID {
			return diag.Errorf("retained DATA ownership postcheck failed")
		}
	}
	if !reflect.DeepEqual(dataVolumes(v), dataVolumes(after)) {
		return diag.Errorf("retained DATA identity changed; resource ID retained")
	}
	d.SetId("")
	return nil
}

func dataVolumes(v vm) []volume {
	out := []volume{}
	for _, item := range v.Volumes {
		if item.Kind == "data" {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func plannedVersion(d *schema.ResourceData) int {
	previous, _ := d.GetChange("version")
	if n, ok := previous.(int); ok && n > 0 {
		return n
	}
	return d.Get("version").(int)
}

func managedCreate(get func(string) any) bool {
	return get("subnet_id").(string) != "" || len(get("ssh_authorized_keys").([]any)) > 0 || len(get("dns_servers").([]any)) > 0 || get("ip").(string) != "" || get("mac").(string) != "" || get("vcpus").(int) > 0 || get("memory_mb").(int) > 0 || get("disk_gb").(int) > 0 || get("data_disk_gb").(int) > 0 || get("data_protected").(bool)
}

func validateManagedFields(get func(string) any) error {
	keys := get("ssh_authorized_keys").([]any)
	subnet := get("subnet_id").(string)
	if !managedCreate(get) {
		return nil
	} // Existing internal bare/Fake contract remains compatible.
	if get("vcpus").(int) < 1 || get("memory_mb").(int) < 1 || get("disk_gb").(int) < 1 || get("data_disk_gb").(int) < 0 {
		return fmt.Errorf("managed create requires explicit CPU/RAM/OS size")
	}
	ip, mac := get("ip").(string), get("mac").(string)
	if subnet == "" && (ip == "" || mac == "") {
		return fmt.Errorf("LAN create requires explicit IP and MAC")
	}
	if subnet != "" && (!validID.MatchString(subnet) || ip != "" || mac != "") {
		return fmt.Errorf("subnet create requires a stable subnet ID and server-allocated IP and MAC")
	}
	for _, key := range keys {
		s, ok := key.(string)
		if !ok || !strings.HasPrefix(s, "ssh-ed25519 ") || strings.ContainsAny(s, "\r\n") {
			return fmt.Errorf("managed create requires explicit Ed25519 public keys")
		}
	}
	return nil
}
