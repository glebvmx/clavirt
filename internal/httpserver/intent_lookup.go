package httpserver

import (
	"errors"
	"net/url"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// lookupOperation is a read-only POST so intent tokens stay out of URLs/history.
// Every response carries the contract marker: an old server's route 404 must
// never be mistaken for proof that an intent is absent.
func (s *APIService) lookupOperation(body map[string]any, query url.Values) (code int, reply map[string]any) {
	defer func() { reply["intent_lookup_contract"] = "v1" }()
	bad := func() (int, map[string]any) { return 400, errBody(domain.CodeUsage, "invalid intent lookup", nil) }
	if len(query) != 0 || len(body) < 2 || len(body) > 3 {
		return bad()
	}
	for key := range body {
		if key != "op_type" && key != "vm_id" && key != "request" {
			return bad()
		}
	}
	kind, ok := body["op_type"].(string)
	request, rok := body["request"].(map[string]any)
	if !ok || !rok {
		return bad()
	}
	token, ok := request["client_token"].(string)
	if !ok || strings.TrimSpace(token) == "" || len(token) > 256 {
		return bad()
	}
	var op domain.Operation
	var err error
	if kind == string(domain.OpCreate) {
		if _, hasVM := body["vm_id"]; hasVM {
			return bad()
		}
		allowed := map[string]bool{"name": true, "ip": true, "mac": true, "image_digest": true, "config_hash": true, "data_protected": true, "data_volume_path": true, "client_token": true, "disk_gb": true, "memory_mb": true, "vcpus": true, "data_disk_gb": true, "network_name": true, "gateway": true, "ssh_authorized_keys": true, "dns_servers": true, "start_stopped": true, "subnet_id": true}
		for key := range request {
			if !allowed[key] {
				return bad()
			}
		}
		spec, parseErr := createSpecFromBody(request, s.Ex.SSHAccess != nil)
		if parseErr != nil {
			return bad()
		}
		op, err = s.Ex.LookupCreateIntent(spec)
	} else if kind == string(domain.OpGrowDisk) {
		vmID, ok := body["vm_id"].(string)
		if !ok || !projectResourceID(vmID) || !validGrowDiskRequest(request, false) {
			return bad()
		}
		version, _ := expectVersion(request)
		volumeID, _ := request["volume_id"].(string)
		op, err = s.Ex.LookupGrowDiskIntent(vmID, version, int(request["size_gb"].(float64)), token, volumeID)
	} else if kind == string(domain.OpProtectData) {
		vmID, ok := body["vm_id"].(string)
		if !ok || !projectResourceID(vmID) || !protectDataBody(request) {
			return bad()
		}
		version, _ := expectVersion(request)
		op, err = s.Ex.LookupProtectDataIntent(vmID, request["volume_id"].(string), version, token)
	} else {
		vmID, vok := body["vm_id"].(string)
		if !vok || vmID == "" || len(vmID) > 256 || !(len(request) == 2 || kind == "retire" && projectRetireBody(request)) {
			return bad()
		}
		version, parseErr := expectVersion(request)
		if parseErr != nil {
			return bad()
		}
		var contract []string
		if kind == "retire" && len(request) == 3 {
			contract = []string{domain.RetiredDataGCContract}
		}
		op, err = s.Ex.LookupPowerIntent(domain.OpType(kind), vmID, version, token, contract...)
	}
	if err != nil {
		var pe *policy.Error
		if errors.As(err, &pe) {
			switch pe.Code {
			case domain.CodeNotFound:
				return 404, errBody(domain.CodeNotFound, "intent not found", nil)
			case domain.CodeConflict:
				return 409, errBody(domain.CodeConflict, "intent does not match original operation", nil)
			case domain.CodeUsage:
				return bad()
			}
		}
		return 503, errBody(domain.CodeInternal, "intent lookup unavailable", nil)
	}
	return 200, map[string]any{"operation": operationSummary(op)}
}
