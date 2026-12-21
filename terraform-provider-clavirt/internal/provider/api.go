package provider

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/apiclient"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

type api struct {
	client      *apiclient.Client
	retireVMIDs map[string]bool
}
type volume struct {
	Profile   string `json:"profile,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	ID        string `json:"volume_id"`
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Owner     string `json:"owner_vm_id"`
	Protected bool   `json:"data_protected"`
}
type generation struct {
	ID     string `json:"generation_id"`
	Image  string `json:"image_digest"`
	Config string `json:"config_hash"`
}
type retiredVolume struct {
	VolumeID  string `json:"volume_id"`
	Collected bool   `json:"collected"`
}

type vm struct {
	BridgePortHash       string          `json:"bridge_port_hash"`
	RetiredData          []retiredVolume `json:"retired_data"`
	SubnetID             string          `json:"subnet_id"`
	IP                   string          `json:"ip"`
	MAC                  string          `json:"mac"`
	MemoryMB             int             `json:"memory_mb"`
	VCPUs                int             `json:"vcpus"`
	DiskGB               int             `json:"disk_gb"`
	CurrentDataDiskGB    *int            `json:"current_data_disk_gb,omitempty"`
	DataDiskGB           *int            `json:"data_disk_gb"`
	SSHKeys              []string        `json:"ssh_authorized_keys"`
	DNSServers           []string        `json:"dns_servers"`
	ManagedContract      string          `json:"managed_create_contract"`
	ID                   string          `json:"vm_id"`
	Name                 string          `json:"name"`
	State                string          `json:"state"`
	RetainDataRetirement bool            `json:"retain_data_retirement"`
	RetirementVersion    int             `json:"retain_data_retirement_version"`
	Version              int             `json:"version"`
	Protected            bool            `json:"data_protected"`
	ActiveGeneration     string          `json:"active_generation_id"`
	Generations          []generation    `json:"generations"`
	Volumes              []volume        `json:"volumes"`
	QuarantineAt         *float64        `json:"quarantine_started_at"`
	Node                 string          `json:"node_id"`
	UUID                 string          `json:"libvirt_uuid"`
}
type operation struct {
	ID     string `json:"operation_id"`
	Kind   string `json:"op_type"`
	VM     string `json:"vm_id"`
	Status string `json:"status"`
	Code   string `json:"error_code"`
}

var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$`)

func token(parts ...any) string {
	b, _ := json.Marshal(parts)
	return fmt.Sprintf("tf-v1-%x", sha256.Sum256(b))
}
func decode(value any, out any) error {
	b, e := json.Marshal(value)
	if e != nil {
		return fmt.Errorf("invalid API response")
	}
	if json.Unmarshal(b, out) != nil {
		return fmt.Errorf("invalid API response")
	}
	return nil
}
func (a *api) getVM(ctx context.Context, id string) (vm, bool, error) {
	var out struct {
		VM vm `json:"vm"`
	}
	if !validID.MatchString(id) {
		return out.VM, false, fmt.Errorf("invalid stable VM ID")
	}
	status, payload, err := a.client.Call(ctx, http.MethodGet, "/v1/vms/"+url.PathEscape(id), nil)
	if err != nil {
		return out.VM, false, safeHTTP(status)
	}
	if status == 404 {
		return out.VM, false, nil
	}
	if status != 200 {
		return out.VM, false, safeHTTP(status)
	}
	if err = decode(payload, &out); err != nil {
		return out.VM, false, err
	}
	if out.VM.ID != id || out.VM.Version < 0 {
		return out.VM, false, fmt.Errorf("API VM identity/version mismatch")
	}
	return out.VM, true, nil
}
func (a *api) lookup(ctx context.Context, kind, id string, request map[string]any) (operation, bool, error) {
	body := map[string]any{"op_type": kind, "request": request}
	if kind != "create" {
		body["vm_id"] = id
	}
	status, payload, err := a.client.Call(ctx, http.MethodPost, "/v1/operations/lookup", body)
	var out struct {
		Contract string    `json:"intent_lookup_contract"`
		Op       operation `json:"operation"`
	}
	if err != nil {
		return out.Op, false, safeHTTP(status)
	}
	if decode(payload, &out) != nil || out.Contract != "v1" {
		return out.Op, false, fmt.Errorf("backend lacks verified intent-lookup-v1; no lifecycle write permitted")
	}
	if status == 404 {
		return out.Op, false, nil
	}
	if status != 200 {
		return out.Op, false, safeHTTP(status)
	}
	if !validID.MatchString(out.Op.ID) || out.Op.Kind != kind || (kind != "create" && out.Op.VM != id) {
		return out.Op, false, fmt.Errorf("API operation identity mismatch")
	}
	return out.Op, true, nil
}
func (a *api) wait(ctx context.Context, kind, id string, request map[string]any, op operation) (operation, error) {
	if kind == "grow-disk" && (op.Status == "running" || op.Status == "blocked") {
		// Observe only the original intent. A lost observation reply is reconciled
		// through its journal entry; it may already have finalized the operation.
		observe := make(map[string]any, len(request)+1)
		for key, value := range request {
			observe[key] = value
		}
		observe["reconcile"] = "observe"
		_, _, _ = a.client.Call(ctx, http.MethodPost, "/v1/vms/"+url.PathEscape(id)+"/grow-disk", observe)
		current, exists, err := a.lookup(ctx, kind, id, request)
		if err != nil {
			return op, err
		}
		if !exists || current.ID != op.ID {
			return op, fmt.Errorf("original disk growth intent unavailable after observation")
		}
		op = current
	}
	for {
		switch op.Status {
		case "succeeded":
			if op.VM == "" {
				return op, fmt.Errorf("completed intent has no VM identity")
			}
			return op, nil
		case "blocked", "failed", "resolved", "cancelled":
			return op, fmt.Errorf("original %s intent %s is %s; reconcile it, no automatic retry/recovery", kind, op.ID, op.Status)
		case "pending", "running":
		default:
			return op, fmt.Errorf("invalid operation state; original intent retained")
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return op, fmt.Errorf("original intent %s deadline exceeded; reconcile before another change", op.ID)
		case <-timer.C:
		}
		next, exists, err := a.lookup(ctx, kind, id, request)
		if err != nil {
			return op, err
		}
		if !exists {
			return op, fmt.Errorf("original recorded intent disappeared; no lifecycle retry")
		}
		if next.ID != op.ID {
			return op, fmt.Errorf("original intent identity changed")
		}
		op = next
	}
}

// One dispatch after a contract-verified absent lookup. Ambiguous replies are
// reconciled read-only, not retried in this invocation. Explicit later applies
// retain the same creation intent; unique token/matching payload in the backend
// journal is the durable authority, not a provider cache or a temporary checkout.
func (a *api) execute(ctx context.Context, kind, id string, request map[string]any) (operation, error) {
	op, exists, err := a.lookup(ctx, kind, id, request)
	if err != nil {
		return op, err
	}
	if exists {
		return a.wait(ctx, kind, id, request, op)
	}
	if kind == "create" {
		status, payload, e := a.client.Call(ctx, http.MethodGet, "/v1/vms", nil)
		var inventory struct {
			VMs []vm `json:"vms"`
		}
		if e != nil || status != 200 {
			return op, safeHTTP(status)
		}
		if decode(payload, &inventory) != nil || inventory.VMs == nil {
			return op, fmt.Errorf("VM inventory unavailable; no create")
		}
		for _, v := range inventory.VMs {
			if v.Name == request["name"] {
				return op, fmt.Errorf("VM name already exists; import its stable ID or reconcile the original intent, no adoption/create")
			}
		}
	}
	path := "/v1/vms"
	if kind != "create" {
		path += "/" + url.PathEscape(id) + "/" + kind
	}
	status, _, dispatchErr := a.client.Call(ctx, http.MethodPost, path, request)
	op, exists, err = a.lookup(ctx, kind, id, request)
	if err != nil {
		return op, err
	}
	if exists {
		return a.wait(ctx, kind, id, request, op)
	}
	if dispatchErr != nil || status >= 500 || status == 0 {
		return op, fmt.Errorf("original lifecycle reply unknown and intent not yet observable; retain the same intent_id and reconcile before any new intent")
	}
	return op, safeHTTP(status)
}
