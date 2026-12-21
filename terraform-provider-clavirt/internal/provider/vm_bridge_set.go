package provider

import (
	"context"
	"net/http"
	"reflect"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func updateBridgeSet(ctx context.Context, d *schema.ResourceData, a *api) diag.Diagnostics {
	old, desired := d.GetChange("bridge_port_profile_sha256")
	before, exists, err := a.getVM(ctx, d.Id())
	if err != nil || !exists || before.ID != d.Id() || before.UUID == "" || before.UUID != d.Get("libvirt_uuid") || before.Version != plannedVersion(d) ||
		before.SubnetID == "" || before.SubnetID != d.Get("subnet_id") || before.ActiveGeneration == "" || !before.Protected || before.State != "stopped" ||
		before.BridgePortHash != old || (old == "") == (desired == "") || d.HasChange("disk_gb") || d.HasChange("power_state") {
		return diag.Errorf("port binding changed or guest is not stopped and protected; refresh before applying")
	}
	pin := desired
	if pin == "" {
		pin = old
	}
	body := map[string]any{"profile_sha256": pin, "expected_version": before.Version, "present": desired != "", "client_token": token("bridge-port", before.ID, before.UUID, before.Version, old, desired)}
	path := "/v1/vms/" + before.ID + "/bridge-port"
	code, value, err := a.client.Call(ctx, http.MethodPost, path, body)
	if err != nil || code == 0 || code >= 500 {
		// Only inspect the original fenced intent on a lost response.
		body["reconcile"] = "observe"
		code, value, err = a.client.Call(ctx, http.MethodPost, path, body)
	}
	var result struct {
		Operation operation `json:"operation"`
	}
	if err != nil || code != 200 || decode(value, &result) != nil || result.Operation.ID == "" || result.Operation.Kind != "bridge-port" || result.Operation.VM != before.ID ||
		(result.Operation.Status != "succeeded" && result.Operation.Status != "resolved") {
		return diag.Errorf("bridge port outcome unconfirmed; reconcile the original operation before any power change")
	}
	after, exists, err := a.getVM(ctx, d.Id())
	if err != nil || !exists || after.Version != before.Version+1 || after.State != "stopped" || after.ID != before.ID || after.UUID != before.UUID ||
		after.ActiveGeneration != before.ActiveGeneration || !after.Protected || after.SubnetID != before.SubnetID || after.IP != before.IP || after.MAC != before.MAC ||
		!reflect.DeepEqual(dataVolumes(before), dataVolumes(after)) || after.BridgePortHash != desired {
		return diag.Errorf("bridge set postcondition differs; keep the guest stopped and reconcile")
	}
	return setVM(d, a, after)
}
