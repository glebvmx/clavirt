package provider

import (
	"context"
	"reflect"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// growVMDisk uses the saved plan version, including when a previous apply lost
// its reply. A new version after a resolved no-effect intent requires a fresh plan.
func growVMDisk(ctx context.Context, d *schema.ResourceData, a *api, oldSize, size int) diag.Diagnostics {
	version := plannedVersion(d)
	if oldSize <= 0 || size <= oldSize || version < 1 || d.HasChange("power_state") || targetState(d) != "running" {
		return diag.Errorf("disk growth requires one increase to a running VM at its planned version")
	}
	before, found, err := a.getVM(ctx, d.Id())
	if err != nil {
		return failure(err)
	}
	if !found || before.ManagedContract != "v2-stopped" || before.State != "active" ||
		before.UUID == "" || before.UUID != d.Get("libvirt_uuid") || before.Name != d.Get("name") {
		return diag.Errorf("disk growth requires the original running managed VM from this plan")
	}
	status, payload, err := a.client.Call(ctx, "GET", "/v1/project", nil)
	var project struct {
		ID           string `json:"project_id"`
		Contract     string `json:"os_disk_grow_contract"`
		DataContract string `json:"data_disk_grow_contract"`
	}
	if err != nil || status != 200 || decode(payload, &project) != nil ||
		project.ID == "" || !strings.HasPrefix(before.Name, "p-"+project.ID+"--") {
		return diag.Errorf("project does not advertise online disk growth for this VM")
	}

	const kind = "grow-disk"
	request := map[string]any{"expected_version": version, "size_gb": size, "client_token": token(kind, before.ID, version, size)}
	capacity := func(v vm) int { return v.DiskGB }
	if d.HasChange("data_disk_gb") {
		if project.DataContract != "v1-online" || d.HasChange("disk_gb") || d.HasChange("bridge_port_profile_sha256") ||
			!before.Protected || d.Get("data_protected") != true || before.DiskGB != d.Get("disk_gb") ||
			before.ActiveGeneration == "" || before.DataDiskGB == nil || *before.DataDiskGB < 1 {
			return diag.Errorf("expected a protected original DATA disk and an isolated online growth contract")
		}
		volumes := dataVolumes(before)
		if len(volumes) != 1 || volumes[0].ID != "data-1" || volumes[0].Owner != before.ID ||
			!volumes[0].Protected || volumes[0].Profile != "" || volumes[0].SHA256 != "" || !strings.HasPrefix(volumes[0].Path, "/") {
			return diag.Errorf("expected exactly one original protected DATA volume owned by this VM")
		}
		request["volume_id"] = volumes[0].ID
		// The journal only recognizes the original VM generation and DATA path.
		// On a completed plan, a different identity must miss lookup, never write.
		request["client_token"] = token(kind, before.ID, version, volumes[0], before.ActiveGeneration, oldSize, size)
		capacity = func(v vm) int {
			if v.CurrentDataDiskGB == nil || v.DiskGB != before.DiskGB || v.DataDiskGB == nil || *v.DataDiskGB != *before.DataDiskGB {
				return -1
			}
			return *v.CurrentDataDiskGB
		}
	} else if project.Contract != "v1-online" {
		return diag.Errorf("project does not advertise online OS disk growth")
	}
	if before.Version != version || capacity(before) != oldSize {
		if before.Version == version+1 && capacity(before) == size {
			op, exists, err := a.lookup(ctx, kind, before.ID, request)
			if err != nil {
				return failure(err)
			}
			if exists && op.Status == "succeeded" {
				return setVM(d, a, before)
			}
		}
		return diag.Errorf("VM capacity or version changed since the disk growth plan; refresh and inspect its original intent")
	}
	if _, err := a.execute(ctx, kind, before.ID, request); err != nil {
		return failure(err)
	}
	after, found, err := a.getVM(ctx, before.ID)
	if err != nil {
		return failure(err)
	}
	if !found || after.Version != version+1 || capacity(after) != size || after.State != "active" ||
		after.UUID != before.UUID || after.ActiveGeneration != before.ActiveGeneration || after.Name != before.Name ||
		after.Protected != before.Protected || !reflect.DeepEqual(before.Volumes, after.Volumes) {
		return diag.Errorf("disk growth receipt and current VM identity, capacity or volumes disagree")
	}
	return setVM(d, a, after)
}
