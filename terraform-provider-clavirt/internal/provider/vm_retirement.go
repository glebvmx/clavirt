package provider

import (
	"context"
	"reflect"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// retireVM is reached only for an explicitly selected stable ID at its bound endpoint.
func retireVM(ctx context.Context, d *schema.ResourceData, a *api, before vm) diag.Diagnostics {
	status, body, err := a.client.Call(ctx, "GET", "/v1/project", nil)
	var project struct {
		ID        string `json:"project_id"`
		Contract  string `json:"vm_retirement_contract"`
		EmptyData bool   `json:"vm_retirement_empty_data"`
	}
	if err != nil || status != 200 || decode(body, &project) != nil || (project.Contract != "v1-retain-data" && project.Contract != "v2-retired-data-gc") ||
		project.ID == "" || !strings.HasPrefix(before.Name, "p-"+project.ID+"--") {
		return diag.Errorf("project does not advertise the required VM retirement contract")
	}
	originalVersion := plannedVersion(d)
	data := dataVolumes(before)
	collected := 0
	for _, entry := range before.RetiredData {
		if entry.Collected && before.State == "destroyed" && before.RetainDataRetirement {
			collected++
		}
	}
	if before.UUID == "" || before.UUID != d.Get("libvirt_uuid") || before.Name != d.Get("name") ||
		(len(data) != d.Get("data_volume_count") && len(data)+collected != d.Get("data_volume_count")) {
		return diag.Errorf("VM identity, DATA protection or inventory differs from the retirement plan")
	}
	if before.Protected {
		if len(data)+collected == 0 {
			return diag.Errorf("protected DATA inventory is missing")
		}
	} else if !project.EmptyData || d.Get("data_protected").(bool) || d.Get("data_disk_gb").(int) != 0 || !hasEmptyRetirementData(before) {
		return diag.Errorf("project and retirement plan must verify zero DATA allocation")
	}
	for i, vol := range data {
		if vol.Owner != before.ID || !vol.Protected || vol.ID == "" || (i > 0 && data[i-1].ID == vol.ID) {
			return diag.Errorf("expected unique protected DATA owned by this VM")
		}
	}
	if before.RetainDataRetirement {
		// A fresh plan after a lost apply sees the current VM version. The
		// durable receipt supplies the original expected version for lookup.
		if originalVersion != before.Version && originalVersion != before.RetirementVersion {
			return diag.Errorf("retirement receipt differs from the planned VM version")
		}
		originalVersion = before.RetirementVersion
	} else if before.Version != originalVersion || (before.State != "stopped" &&
		(before.State != "quarantined" || before.Protected || !hasEmptyRetirementData(before) ||
			before.QuarantineAt == nil || *before.QuarantineAt <= 0)) {
		return diag.Errorf("VM retirement requires the exact stopped or eligible quarantined VM version in the saved plan")
	}
	if originalVersion < 1 {
		return diag.Errorf("original retirement version unavailable")
	}
	request := map[string]any{"expected_version": originalVersion, "client_token": token("retire", before.ID, originalVersion)}
	if project.Contract == "v2-retired-data-gc" {
		request["retirement_contract"] = project.Contract
	}
	if before.RetainDataRetirement {
		// A recorded retirement may only be reconciled, never dispatched again.
		op, found, err := a.lookup(ctx, "retire", before.ID, request)
		if project.Contract == "v2-retired-data-gc" && (err != nil || !found) {
			// A previously committed v1 retirement can be read after a server upgrade.
			delete(request, "retirement_contract")
			op, found, err = a.lookup(ctx, "retire", before.ID, request)
		}
		if err != nil || !found || op.Status != "succeeded" {
			return diag.Errorf("original successful retirement intent is unavailable; state retained")
		}
	} else if _, err = a.execute(ctx, "retire", before.ID, request); err != nil {
		return failure(err)
	}
	after, found, err := a.getVM(ctx, before.ID)
	if err != nil {
		return failure(err)
	}
	if !found || !after.RetainDataRetirement || after.RetirementVersion != originalVersion ||
		after.Version <= originalVersion || (after.State != "quarantined" && after.State != "destroyed") ||
		after.QuarantineAt == nil || *after.QuarantineAt <= 0 || after.UUID != before.UUID ||
		after.Name != before.Name || after.Protected != before.Protected || !retiredVolumesMatch(data, after) ||
		(!before.Protected && !hasEmptyRetirementData(after)) {
		return diag.Errorf("retirement receipt or retained DATA identity mismatch; resource ID retained")
	}
	if before.State == "quarantined" && (before.QuarantineAt == nil || after.QuarantineAt == nil ||
		*before.QuarantineAt != *after.QuarantineAt) {
		return diag.Errorf("legacy quarantine deadline changed; resource ID retained")
	}
	d.SetId("")
	return nil
}

func retiredVolumesMatch(before []volume, after vm) bool {
	observed := dataVolumes(after)
	if reflect.DeepEqual(before, observed) {
		return true
	}
	if after.State != "destroyed" {
		return false
	}
	remaining := make([]volume, 0, len(before))
	for _, volume := range before {
		collected := false
		for _, entry := range after.RetiredData {
			if entry.VolumeID == volume.ID && entry.Collected {
				collected = true
				break
			}
		}
		if !collected {
			remaining = append(remaining, volume)
		}
	}
	return len(remaining) == len(observed) && (len(remaining) == 0 || reflect.DeepEqual(remaining, observed))
}

func hasEmptyRetirementData(v vm) bool {
	if v.DataDiskGB == nil || *v.DataDiskGB != 0 {
		return false
	}
	for _, vol := range v.Volumes {
		switch vol.Kind {
		case "data", "data_snapshot", "data_retained":
			return false
		}
		if vol.Protected {
			return false
		}
	}
	return true
}
