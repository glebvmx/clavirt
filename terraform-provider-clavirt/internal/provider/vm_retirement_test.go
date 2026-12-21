package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestProtectedProjectRetirement(t *testing.T) {
	for _, mode := range []string{
		"success", "v2-success", "v2-collected", "replay-after-GC", "not-approved", "old-backend", "stale-version", "foreign-volume", "lost-volume", "missing-original", "missing-vm",
		"empty-success", "empty-old-backend", "empty-snapshot", "empty-false-allocation",
		"empty-legacy-quarantine", "empty-legacy-timestamp-changed", "empty-legacy-stale", "empty-legacy-snapshot",
	} {
		t.Run(mode, func(t *testing.T) {
			v := vm{ID: "vm-42", UUID: "fixture-uuid", Name: "p-demo--one", State: "stopped", Version: 5, Protected: true,
				Volumes: []volume{{ID: "vol-data", Owner: "vm-42", Kind: "data", Protected: true}}}
			if mode == "foreign-volume" {
				v.Volumes[0].Owner = "vm-43"
			}
			empty := strings.HasPrefix(mode, "empty-")
			if empty {
				dataGB := 0
				v.Protected, v.DataDiskGB, v.Volumes = false, &dataGB, nil
				if mode == "empty-snapshot" {
					v.Volumes = []volume{{ID: "retained", Owner: v.ID, Kind: "data_snapshot"}}
				}
				if mode == "empty-false-allocation" {
					*v.DataDiskGB = 1
				}
				if strings.HasPrefix(mode, "empty-legacy-") {
					stamp := float64(12345)
					v.State, v.QuarantineAt = "quarantined", &stamp
				}
				if mode == "empty-legacy-snapshot" {
					v.Volumes = []volume{{ID: "retained", Owner: v.ID, Kind: "data_snapshot"}}
				}
			}
			var complete atomic.Bool
			var dispatch atomic.Int32
			complete.Store(mode == "replay-after-GC" || mode == "v2-collected" || mode == "missing-original")
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/vms/vm-42":
					if mode == "missing-vm" {
						reply(w, 404, map[string]any{})
						return
					}
					out := v
					if complete.Load() {
						stamp := float64(12345)
						if mode == "empty-legacy-timestamp-changed" {
							stamp++
						}
						out.QuarantineAt = &stamp
						out.RetainDataRetirement = true
						out.RetirementVersion = 5
						out.State = "quarantined"
						out.Version = 6
						if mode == "replay-after-GC" {
							out.State = "destroyed"
							out.Version = 7
						}
						if mode == "v2-collected" {
							out.State, out.Version, out.Volumes = "destroyed", 8, nil
							out.RetiredData = []retiredVolume{{VolumeID: "vol-data", Collected: true}}
						}
						if mode == "lost-volume" {
							out.Volumes = nil
						}
					}
					reply(w, 200, map[string]any{"vm": out})
				case "/v1/project":
					if mode == "not-approved" {
						t.Error("unselected ID attempted project retirement")
					}
					contract := "v1-retain-data"
					if strings.HasPrefix(mode, "v2-") {
						contract = "v2-retired-data-gc"
					}
					if mode == "old-backend" {
						contract = ""
					}
					reply(w, 200, map[string]any{
						"project_id": "demo", "vm_retirement_contract": contract, "vm_retirement_empty_data": mode != "empty-old-backend",
					})
				case "/v1/operations/lookup":
					var body struct {
						Kind    string         `json:"op_type"`
						VM      string         `json:"vm_id"`
						Request map[string]any `json:"request"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.VM != v.ID || body.Kind != "retire" || body.Request["client_token"] != token("retire", v.ID, 5) || body.Request["expected_version"] != float64(5) {
						t.Error("lookup of wrong retirement", body)
					}
					if !complete.Load() || mode == "missing-original" {
						lookupReply(w, 404, operation{})
						return
					}
					lookupReply(w, 200, operation{ID: "op-2", Kind: "retire", VM: v.ID, Status: "succeeded"})
				case "/v1/vms/vm-42/retire":
					if mode == "v2-success" {
						var request map[string]any
						if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["retirement_contract"] != "v2-retired-data-gc" {
							t.Error("missing v2 request contract", err)
						}
					}
					dispatch.Add(1)
					complete.Store(true)
					// A lost response after committing must be reconciled by lookup.
					reply(w, 503, map[string]any{})
				default:
					t.Error("unexpected route", r.Method, r.URL.Path)
					w.WriteHeader(403)
				}
			}))
			defer s.Close()
			d := schema.TestResourceDataRaw(t, vmResource().Schema, map[string]any{"name": v.Name})
			d.SetId(v.ID)
			d.Set("libvirt_uuid", v.UUID)
			d.Set("version", 5)
			d.Set("data_volume_count", len(dataVolumes(v)))
			if mode == "stale-version" || mode == "empty-legacy-stale" {
				d.Set("version", 4)
			}
			if mode == "replay-after-GC" {
				d.Set("version", 7)
			}
			a := clientFor(s)
			a.retireVMIDs = map[string]bool{v.ID: mode != "not-approved"}
			diag := deleteVM(context.Background(), d, a)
			success := mode == "success" || mode == "v2-success" || mode == "v2-collected" || mode == "replay-after-GC" || mode == "empty-success" || mode == "empty-legacy-quarantine"
			if success != (d.Id() == "") || success == diag.HasError() {
				t.Fatalf("unexpected retirement outcome: id=%q diagnostics=%v", d.Id(), diag)
			}
			expected := int32(0)
			if mode == "success" || mode == "v2-success" || mode == "lost-volume" || mode == "empty-success" ||
				mode == "empty-legacy-quarantine" || mode == "empty-legacy-timestamp-changed" {
				expected = 1
			}
			if dispatch.Load() != expected {
				t.Fatalf("dispatches=%d expected=%d", dispatch.Load(), expected)
			}
		})
	}
}
