package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/observability"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
)

// APIService is the G5 JSON surface over executor (parity with Python ApiService).
type APIService struct {
	Ex  *executor.Executor
	Obs *observability.Service // optional O01 read-only; nil ⇒ observability routes 404
}

func (s *APIService) Handle(method, path string, body map[string]any) (int, map[string]any) {
	return s.HandleContext(context.Background(), method, path, body)
}

func (s *APIService) HandleContext(ctx context.Context, method, path string, body map[string]any) (int, map[string]any) {
	if body == nil {
		body = map[string]any{}
	}
	path, query := splitPathQuery(path)
	parts := splitPath(path)
	switch {
	case method == http.MethodPost && eq(parts, "v1", "operations", "lookup"):
		return s.lookupOperation(body, query)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "migrate-live":
		return s.migrateLive(ctx, parts[2], body)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "operations" && parts[3] == "cancel-live":
		for key := range body {
			if key != "idempotency_key" {
				return 400, errBody(domain.CodeUsage, "native cancellation takes the original operation and idempotency key only", nil)
			}
		}
		key, _ := body["idempotency_key"].(string)
		op, err := s.Ex.CancelLiveMigration(ctx, parts[2], key)
		return opResult(op, err)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "operations" && parts[3] == "reconcile-live":
		if len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "live reconciliation takes the original operation only", nil)
		}
		op, err := s.Ex.ReconcileLiveMigration(ctx, parts[2])
		return opResult(op, err)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "operations" && parts[3] == "cancel-held-live":
		if len(body) != 0 {
			return 400, errBody(domain.CodeUsage, "held cancellation takes the original operation ID only", nil)
		}
		op, err := s.Ex.CancelHeldLiveMigration(parts[2])
		return opResult(op, err)
	case (method == http.MethodGet || method == http.MethodPost) && eq(parts, "v1", "security-groups"):
		return s.securityGroups(ctx, method == http.MethodPost, body, query)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "security-group-link":
		return s.securityGroupLink(ctx, parts[2], body, query)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "ip-reservation":
		return s.reserveIP(ctx, parts[2], body, query)
	case method == http.MethodPost && len(parts) == 6 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "volumes":
		return s.handleVolume(ctx, parts[2], parts[4], parts[5], body)
	case method == http.MethodGet && eq(parts, "v1", "images"):
		return 200, map[string]any{"images": provisioner.Images()}
	case method == http.MethodPost && (len(parts) == 4 || len(parts) == 5 && (parts[4] == "preview" || parts[4] == "resume")) && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "guest-network":
		action := "apply"
		if len(parts) == 5 {
			action = parts[4]
		}
		return s.guestNetwork(ctx, parts[2], action, body, query)
	case method == http.MethodPost && len(parts) >= 4 && len(parts) <= 5 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "boot-policy" && (len(parts) == 4 || parts[4] == "preview" || parts[4] == "resume"):
		action := "apply"
		if len(parts) == 5 {
			action = parts[4]
		}
		return s.bootPolicy(ctx, parts[2], action, body, query)
	case method == http.MethodPost && len(parts) >= 4 && len(parts) <= 5 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "copy-network" && (len(parts) == 4 || parts[4] == "preview" || parts[4] == "resume"):
		action := "apply"
		if len(parts) == 5 {
			action = parts[4]
		}
		return s.copyNetwork(ctx, parts[2], action, body, query)
	case method == http.MethodPost && (len(parts) == 4 || len(parts) == 5 && (parts[4] == "preview" || parts[4] == "resume")) && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "guest-key-maintenance":
		action := "apply"
		if len(parts) == 5 {
			action = parts[4]
		}
		return s.guestMaintenance(ctx, parts[2], action, body, query)
	case method == http.MethodPost && len(parts) >= 4 && len(parts) <= 5 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "seed-key-rotation" && (len(parts) == 4 || parts[4] == "resume" || parts[4] == "preview"):
		action := "apply"
		if len(parts) == 5 {
			action = parts[4]
		}
		return s.seedRotation(ctx, parts[2], action, body, query)
	case method == http.MethodPost && (eq(parts, "v1", "vm-copies") || eq(parts, "v1", "vm-copies", "preview") || eq(parts, "v1", "vm-copies", "resume")):
		action := "prepare"
		if len(parts) == 3 {
			action = parts[2]
		}
		return s.prepareCopy(ctx, action, body, query)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "backup-policy-slots":
		if len(body) != 0 || len(query) != 0 {
			return 400, errBody(domain.CodeUsage, "empty policy admission request required", nil)
		}
		op, reused, err := s.Ex.AdmitBackupPolicy(ctx, parts[2])
		if err != nil {
			return mapErr(err)
		}
		return 200, map[string]any{"operation": opToMap(op), "reused": reused, "execution_granted": false}
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "operations" && parts[3] == "backup-policy-run":
		if len(body) != 0 || len(query) != 0 {
			return 400, errBody(domain.CodeUsage, "empty configured policy run request required", nil)
		}
		out, err := s.Ex.RunBackupPolicy(ctx, parts[2])
		if err != nil {
			return mapErr(err)
		}
		return 200, map[string]any{"operation": opToMap(out.Operation), "reused": out.Reused, "slot_completed": true, "execution_granted": false}
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "operations" && parts[3] == "backup-policy-recover":
		if len(body) != 0 || len(query) != 0 {
			return 400, errBody(domain.CodeUsage, "empty configured original policy recovery request required", nil)
		}
		out, err := s.Ex.RecoverBackupPolicy(ctx, parts[2])
		if err != nil {
			return mapErr(err)
		}
		return 200, map[string]any{"operation": opToMap(out.Operation), "reused": out.Reused, "source_restored": out.SourceRestored, "slot_completed": false, "execution_granted": false}
	case coldRecoveryRequest(method, path):
		action := ""
		if len(parts) == 5 {
			action = parts[4]
		}
		return s.coldRestoreOrRecovery(ctx, parts[2], body, action, true)
	case coldRestoreRequest(method, path):
		action := ""
		if len(parts) == 5 {
			action = parts[4]
		}
		return s.coldRestore(ctx, parts[2], body, action)
	case method == http.MethodPost && (len(parts) == 4 || len(parts) == 5 && (parts[4] == "resume" || parts[4] == "abort")) && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "backup-cold":
		action := "collect"
		if len(parts) == 5 {
			action = parts[4]
		}
		return s.coldBackup(ctx, parts[2], body, action)
	case method == http.MethodGet && eq(parts, "healthz"):
		return 200, map[string]any{"ok": true, "service": "kvm-platform-api", "runtime": "go"}
	case method == http.MethodGet && eq(parts, "v1", "vms"):
		vms, e := s.Ex.Store.ListVMs()
		if e != nil {
			return mapErr(e)
		}
		arr := make([]any, 0, len(vms))
		for _, vm := range vms {
			arr = append(arr, vmToMap(vm))
		}
		return 200, map[string]any{"vms": arr}
	case method == http.MethodPost && eq(parts, "v1", "vms"):
		spec, e := createSpecFromBody(body, s.Ex.SSHAccess != nil)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		op, vm, e := s.Ex.CreateVMContext(ctx, spec)
		if e != nil {
			return mapErr(e)
		}
		return 201, map[string]any{"operation": opToMap(op), "vm": vmToMap(vm)}
	case method == http.MethodPost && eq(parts, "v1", "vms", "import"):
		allowed := map[string]bool{"libvirt_uuid": true, "node_id": true, "preview_fingerprint": true, "expected_version": true, "client_token": true}
		for key := range body {
			if !allowed[key] {
				return 400, errBody(domain.CodeUsage, "unknown import field", nil)
			}
		}
		ev, err := expectVersion(body)
		if err != nil {
			return 400, errBody(domain.CodeUsage, err.Error(), nil)
		}
		uuid, _ := body["libvirt_uuid"].(string)
		node, _ := body["node_id"].(string)
		fingerprint, _ := body["preview_fingerprint"].(string)
		token, _ := body["client_token"].(string)
		op, vm, err := s.Ex.ImportVM(executor.ImportSpec{UUID: uuid, NodeID: node, Fingerprint: fingerprint, ExpectedVersion: ev, ClientToken: token})
		if err != nil {
			return mapErr(err)
		}
		return 200, map[string]any{"operation": opToMap(op), "vm": vmToMap(vm)}
	case method == http.MethodPost && eq(parts, "v1", "vms", "import-preview"):
		uuid, _ := body["libvirt_uuid"].(string)
		preview, err := s.Ex.PreviewImport(uuid)
		if err != nil {
			return mapErr(err)
		}
		return 200, map[string]any{"preview": preview}
	case method == http.MethodPost && eq(parts, "v1", "vms", "enroll"):
		uuid, _ := body["libvirt_uuid"].(string)
		tok, _ := body["client_token"].(string)
		op, vm, e := s.Ex.EnrollExisting(uuid, tok)
		if e != nil {
			return mapErr(e)
		}
		code := 201
		if op.OperationID == "" {
			code = 200
		}
		return code, map[string]any{"operation": opToMap(op), "vm": vmToMap(vm)}
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "start":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		tok, _ := body["client_token"].(string)
		op, e := s.Ex.Start(parts[2], ev, tok)
		return opResult(op, e)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "stop":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		tok, _ := body["client_token"].(string)
		op, e := s.Ex.Stop(parts[2], ev, tok)
		return opResult(op, e)
	case method == http.MethodGet && len(parts) == 3 && parts[0] == "v1" && parts[1] == "vms":
		vm, e := s.Ex.Store.GetVM(parts[2])
		if e != nil {
			return mapErr(e)
		}
		return 200, map[string]any{"vm": vmToMap(vm)}
	case method == http.MethodGet && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "backup-observation":
		if len(body) != 0 || len(query) != 1 || len(query["nonce"]) != 1 || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(query.Get("nonce")) {
			return 400, errBody(domain.CodeUsage, "one fresh observation nonce required", nil)
		}
		o, err := s.Ex.Store.ObserveBackupOwner(parts[2])
		if err != nil {
			return mapErr(err)
		}
		return 200, map[string]any{"observation": o, "nonce": query.Get("nonce")}
	case method == http.MethodGet && len(parts) == 4 && parts[0] == "v1" && parts[1] == "operations" && parts[3] == "backup-policy-observation":
		if len(body) != 0 || len(query) != 1 || len(query["nonce"]) != 1 || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(query.Get("nonce")) {
			return 400, errBody(domain.CodeUsage, "one fresh observation nonce required", nil)
		}
		o, err := s.Ex.ObserveBackupPolicySlot(parts[2])
		if err != nil {
			return mapErr(err)
		}
		return 200, map[string]any{"observation": o, "nonce": query.Get("nonce")}
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "quarantine":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		tok, _ := body["client_token"].(string)
		op, e := s.Ex.Quarantine(parts[2], ev, tok)
		return opResult(op, e)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "restore":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		tok, _ := body["client_token"].(string)
		op, e := s.Ex.Restore(parts[2], ev, tok)
		return opResult(op, e)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "gc":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		tok, _ := body["client_token"].(string)
		op, e := s.Ex.GCIfDue(parts[2], ev, tok)
		return opResult(op, e)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "resolve-blocked":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		opID, _ := body["blocked_operation_id"].(string)
		if opID == "" {
			return 400, errBody(domain.CodeUsage, "missing field blocked_operation_id", nil)
		}
		op, e := s.Ex.ResolveBlocked(executor.ResolveBlockedSpec{
			VmID: parts[2], OperationID: opID, ExpectedVersion: ev,
		})
		return opResult(op, e)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "unprotect":
		op, e := s.Ex.DenyRemoveData(parts[2])
		if e != nil {
			return mapErr(e)
		}
		return 403, map[string]any{"operation": opToMap(op)}
	case method == http.MethodGet && eq(parts, "v1", "operations"):
		return s.operationHistory(query)
	case method == http.MethodGet && len(parts) == 3 && parts[0] == "v1" && parts[1] == "operations":
		op, e := s.Ex.Store.GetOperation(parts[2])
		if e != nil {
			return mapErr(e)
		}
		return 200, map[string]any{"operation": opToMap(op)}
	case method == http.MethodPost && eq(parts, "v1", "reconcile"):
		ops, e := s.Ex.Reconcile()
		if e != nil {
			return mapErr(e)
		}
		arr := make([]any, 0, len(ops))
		for _, op := range ops {
			arr = append(arr, opToMap(op))
		}
		return 200, map[string]any{"operations": arr}
	case method == http.MethodPost && len(parts) == 5 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "migrate-cold" && parts[4] == "rollback":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		key, _ := body["idempotency_key"].(string)
		migrationID, _ := body["migration_operation_id"].(string)
		op, e := s.Ex.RollbackColdMigration(executor.ColdMigrateRollbackSpec{VmID: parts[2], MigrationOperationID: migrationID, IdempotencyKey: key, ExpectedVersion: ev})
		return opResult(op, e)
	case method == http.MethodPost && len(parts) == 5 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "migrate-cold" && parts[4] == "cleanup-source":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		key, _ := body["idempotency_key"].(string)
		op, e := s.Ex.CleanupColdMigrateSource(executor.ColdMigrateCleanupSpec{
			VmID: parts[2], IdempotencyKey: key, ExpectedVersion: ev,
		})
		return opResult(op, e)
	case method == http.MethodPost && len(parts) == 5 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "migrate-cold" && parts[4] == "plan":
		// Read-only dry-run: verifiable plan, no journal / no transport.
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		dest, _ := body["dest_node"].(string)
		key, _ := body["idempotency_key"].(string)
		src, _ := body["source_node"].(string)
		plan, e := s.Ex.PlanColdMigrate(executor.ColdMigratePlanSpec{
			VmID: parts[2], DestNode: dest, IdempotencyKey: key, ExpectedVersion: ev, SourceNode: src,
		})
		if e != nil {
			return mapErr(e)
		}
		return 200, map[string]any{"plan": plan}
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "migrate-cold":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		dest, _ := body["dest_node"].(string)
		key, _ := body["idempotency_key"].(string)
		src, _ := body["source_node"].(string)
		op, e := s.Ex.MigrateCold(executor.ColdMigrateSpec{
			VmID: parts[2], DestNode: dest, IdempotencyKey: key, ExpectedVersion: ev, SourceNode: src,
		})
		return opResult(op, e)
	case method == http.MethodPost && len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && parts[3] == "replace-generation":
		ev, e := expectVersion(body)
		if e != nil {
			return 400, errBody(domain.CodeUsage, e.Error(), nil)
		}
		img, _ := body["image_digest"].(string)
		cfg, _ := body["config_hash"].(string)
		if img == "" || cfg == "" {
			return 400, errBody(domain.CodeUsage, "missing field image_digest or config_hash", nil)
		}
		tok, _ := body["client_token"].(string)
		keys, err := sshKeysFromBody(body)
		if err != nil {
			return 400, errBody(domain.CodeUsage, err.Error(), nil)
		}
		if keys != nil && len(keys) == 0 {
			return 400, errBody(domain.CodeUsage, "invalid ssh_authorized_keys", nil)
		}
		op, e := s.Ex.ReplaceGeneration(executor.ReplaceSpec{
			VmID: parts[2], ExpectedVersion: ev, ImageDigest: img, ConfigHash: cfg, ClientToken: tok,
			SSHAuthorizedKeys: keys,
		})
		return opResult(op, e)
	case method == http.MethodGet && len(parts) >= 2 && parts[0] == "v1" && parts[1] == "observability":
		return s.handleObservability(ctx, method, parts, query)
	default:
		return 404, errBody(domain.CodeNotFound, "route not found", nil)
	}
}

func splitPathQuery(path string) (string, url.Values) {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		q, _ := url.ParseQuery(path[i+1:])
		return path[:i], q
	}
	return path, url.Values{}
}

func opResult(op domain.Operation, err error) (int, map[string]any) {
	if err != nil {
		return mapErr(err)
	}
	switch op.Status {
	case domain.OpSucceeded, domain.OpResolved:
		return 200, map[string]any{"operation": opToMap(op)}
	default:
		return 409, map[string]any{"operation": opToMap(op)}
	}
}

func splitPath(path string) []string {
	var parts []string
	for _, p := range strings.Split(path, "/") {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}

func eq(parts []string, want ...string) bool {
	if len(parts) != len(want) {
		return false
	}
	for i := range want {
		if parts[i] != want[i] {
			return false
		}
	}
	return true
}

func expectVersion(body map[string]any) (int, error) {
	raw, ok := body["expected_version"]
	if !ok {
		return 0, errors.New("missing field expected_version")
	}
	switch v := raw.(type) {
	case float64:
		return int(v), nil
	case int:
		return v, nil
	case int64:
		return int(v), nil
	case json.Number:
		i, err := v.Int64()
		return int(i), err
	case string:
		return strconv.Atoi(v)
	default:
		return 0, errors.New("expected_version must be int")
	}
}

func createSpecFromBody(body map[string]any, allowProjectSeed bool) (executor.CreateSpec, error) {
	name, _ := body["name"].(string)
	if name == "" {
		return executor.CreateSpec{}, errors.New("missing field name")
	}
	img, _ := body["image_digest"].(string)
	cfg, _ := body["config_hash"].(string)
	if img == "" || cfg == "" {
		return executor.CreateSpec{}, errors.New("missing field image_digest or config_hash")
	}
	spec := executor.CreateSpec{
		Name:          name,
		ImageDigest:   img,
		ConfigHash:    cfg,
		DataProtected: boolVal(body["data_protected"]),
	}
	if raw, present := body["start_stopped"]; present {
		value, ok := raw.(bool)
		if !ok {
			return executor.CreateSpec{}, errors.New("start_stopped requires boolean")
		}
		spec.StartStopped = value
	}
	keys, err := sshKeysFromBody(body)
	if err != nil {
		return executor.CreateSpec{}, err
	}
	if keys != nil && len(keys) == 0 && !allowProjectSeed {
		return executor.CreateSpec{}, errors.New("invalid ssh_authorized_keys")
	}
	spec.SSHAuthorizedKeys = keys
	if raw, present := body["dns_servers"]; present {
		values, ok := raw.([]any)
		if !ok || len(values) == 0 {
			return executor.CreateSpec{}, errors.New("dns_servers must be a nonempty array")
		}
		for _, value := range values {
			server, ok := value.(string)
			if !ok {
				return executor.CreateSpec{}, errors.New("invalid dns_servers")
			}
			spec.DNSServers = append(spec.DNSServers, server)
		}
		if err := provisioner.ValidateDNSServers(spec.DNSServers); err != nil {
			return executor.CreateSpec{}, err
		}
	}
	if subnet, present := body["subnet_id"]; present {
		id, ok := subnet.(string)
		if !ok || !projectResourceID(id) {
			return executor.CreateSpec{}, errors.New("invalid project subnet ID")
		}
		spec.SubnetID = id
	}
	if ip, ok := body["ip"].(string); ok {
		spec.IP = ip
	}
	if mac, ok := body["mac"].(string); ok {
		spec.MAC = mac
	}
	if p, ok := body["data_volume_path"].(string); ok {
		spec.DataVolumePath = p
	}
	if t, ok := body["client_token"].(string); ok {
		spec.ClientToken = t
	}
	if v, err := optionalInt(body, "disk_gb"); err != nil {
		return executor.CreateSpec{}, err
	} else if v != nil {
		spec.DiskGB = *v
	}
	if v, err := optionalInt(body, "memory_mb"); err != nil {
		return executor.CreateSpec{}, err
	} else if v != nil {
		spec.MemoryMB = *v
	}
	if v, err := optionalInt(body, "vcpus"); err != nil {
		return executor.CreateSpec{}, err
	} else if v != nil {
		spec.VCPUs = *v
	}
	if v, err := optionalInt(body, "data_disk_gb"); err != nil {
		return executor.CreateSpec{}, err
	} else if v != nil {
		spec.DataDiskGB = *v
	}
	if n, ok := body["network_name"].(string); ok {
		spec.NetworkName = n
	}
	if g, ok := body["gateway"].(string); ok {
		spec.Gateway = g
	}
	return spec, nil
}

func sshKeysFromBody(body map[string]any) ([]string, error) {
	raw, present := body["ssh_authorized_keys"]
	if !present {
		return nil, nil
	} // Historical synthetic requests; native admission requires keys.
	keys := []string{}
	switch values := raw.(type) {
	case []string:
		keys = append(keys, values...)
	case []any:
		if len(values) > 16 {
			return nil, errors.New("invalid ssh_authorized_keys")
		}
		for _, value := range values {
			key, ok := value.(string)
			if !ok {
				return nil, errors.New("invalid ssh_authorized_keys")
			}
			keys = append(keys, key)
		}
	default:
		return nil, errors.New("ssh_authorized_keys must be an array")
	}
	if len(keys) > 0 {
		if err := provisioner.ValidateSSHKeys(keys); err != nil {
			return nil, errors.New("invalid ssh_authorized_keys")
		}
	}
	return keys, nil
}

func optionalInt(body map[string]any, key string) (*int, error) {
	raw, ok := body[key]
	if !ok || raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case float64:
		n := int(v)
		return &n, nil
	case int:
		n := v
		return &n, nil
	case int64:
		n := int(v)
		return &n, nil
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			return nil, fmt.Errorf("%s must be int", key)
		}
		n := int(i)
		return &n, nil
	case string:
		i, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("%s must be int", key)
		}
		return &i, nil
	default:
		return nil, fmt.Errorf("%s must be int", key)
	}
}

func boolVal(v any) bool {
	b, _ := v.(bool)
	return b
}

func mapErr(err error) (int, map[string]any) {
	var pe *policy.Error
	if errors.As(err, &pe) {
		status := map[domain.Code]int{
			domain.CodeNotFound:      404,
			domain.CodeConflict:      409,
			domain.CodeDataProtected: 403,
			domain.CodePolicyDeny:    403,
			domain.CodeOCC:           409,
			domain.CodeForeign:       403,
			domain.CodeUnknownState:  409,
			domain.CodeUsage:         400,
			domain.CodeStorageFull:   507,
		}[pe.Code]
		if status == 0 {
			status = 400
		}
		return status, errBody(pe.Code, pe.Message, pe.Details)
	}
	return 500, errBody(domain.CodeInternal, err.Error(), nil)
}

func errBody(code domain.Code, msg string, details map[string]any) map[string]any {
	e := map[string]any{"code": string(code), "message": msg}
	if details != nil {
		e["details"] = details
	}
	return map[string]any{"error": e}
}

func vmToMap(vm domain.VmRecord) map[string]any {
	b, _ := json.Marshal(vm)
	var m map[string]any
	// Raw imported inventories carry int64 nanoseconds/inodes; float64 loses bits.
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	_ = dec.Decode(&m)
	return m
}

func opToMap(op domain.Operation) map[string]any {
	return map[string]any{
		"operation_id":  op.OperationID,
		"op_type":       string(op.OpType),
		"vm_id":         op.VmID,
		"status":        string(op.Status),
		"stage":         op.Stage,
		"error_code":    op.ErrorCode,
		"error_message": op.ErrorMessage,
		"client_token":  op.ClientToken,
	}
}
