package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

type ProjectManagedPostgreSQLProfile struct {
	AdditionalDatabaseRequests bool                                             `json:"additional_database_requests,omitempty"`
	RestoreRequests            bool                                             `json:"restore_requests,omitempty"`
	ProvisionRequests          bool                                             `json:"provision_requests,omitempty"`
	BackupRequests             bool                                             `json:"backup_requests,omitempty"`
	ImageDigest                string                                           `json:"image_digest"`
	SSHAuthorizedKeys          []string                                         `json:"ssh_authorized_keys"`
	CredentialFiles            executor.ProjectManagedPostgreSQLCredentialFiles `json:"credentials"`
	CARef                      string                                           `json:"ca_ref"`
}

func (profile ProjectManagedPostgreSQLProfile) validate(images []string) error {
	if !projectDigest.MatchString(profile.ImageDigest) || !slices.Contains(images, profile.ImageDigest) ||
		provisioner.ValidateSSHKeys(profile.SSHAuthorizedKeys) != nil ||
		!projectResourceID(profile.CARef) || !projectResourceID(profile.CredentialFiles.CredentialRef) {
		return fmt.Errorf("invalid managed PostgreSQL project profile")
	}
	for _, path := range []string{profile.CredentialFiles.CACertificateFile, profile.CredentialFiles.CAKeyFile,
		profile.CredentialFiles.ApplicationPasswordFile, profile.CredentialFiles.ReplicationPasswordFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || fssecure.RequireOwnerOnly(path) != nil {
			return fmt.Errorf("managed PostgreSQL credentials require canonical private files")
		}
	}
	return nil
}

func (p *ProjectProfile) managedPostgreSQLIntent(r *http.Request, body map[string]any, actor string) (store.ProjectManagedPostgreSQLSpec, string, error) {
	spec := store.ProjectManagedPostgreSQLSpec{DeletionProtection: true}
	version, versionOK := body["expected_version"].(float64)
	token, ok := body["client_token"].(string)
	if r.URL.RawQuery != "" || !versionOK || version != 0 || !ok || token == "" || len(token) > 256 {
		return spec, "", &policy.Error{Code: domain.CodeUsage, Message: "managed PostgreSQL requires the original intent and zero version"}
	}
	profile := p.ManagedPostgreSQL
	if profile == nil {
		return spec, "", &policy.Error{Code: domain.CodePolicyDeny, Message: "managed PostgreSQL project profile required"}
	}
	p.bindIntent(body, actor)
	token = body["client_token"].(string)
	delete(body, "client_token")
	delete(body, "expected_version")
	for key := range body {
		if strings.EqualFold(key, "ca_ref") || strings.EqualFold(key, "credential_ref") {
			return spec, "", &policy.Error{Code: domain.CodeUsage, Message: "managed PostgreSQL credential references are set by the project profile"}
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return spec, "", &policy.Error{Code: domain.CodeUsage, Message: "invalid managed PostgreSQL request"}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil {
		return spec, "", &policy.Error{Code: domain.CodeUsage, Message: "invalid managed PostgreSQL specification"}
	}
	spec.CARef = profile.CARef
	spec.CredentialRef = profile.CredentialFiles.CredentialRef
	return spec, token, nil
}

func (s *Server) lookupManagedPostgreSQLRequest(r *http.Request, body map[string]any, actor, role string) (code int, reply map[string]any) {
	defer func() { reply["intent_lookup_contract"] = "v1" }()
	if role != "owner" {
		return 403, errProject("policy_deny", "managed PostgreSQL intent requires the owner")
	}
	spec, token, err := s.Project.managedPostgreSQLIntent(r, body, actor)
	if err != nil {
		return mapErr(err)
	}
	op, err := s.API.Ex.Store.LookupManagedPostgreSQL(spec, token)
	if err != nil {
		return mapErr(err)
	}
	result := map[string]any{"operation": operationSummary(op)}
	if op.Status != domain.OpSucceeded {
		return 200, result
	}
	networks, err := s.API.Ex.Store.ProjectNetworks()
	if err != nil {
		return mapErr(err)
	}
	for _, network := range networks {
		if network.ID != spec.VPCID {
			continue
		}
		for _, cluster := range network.PostgreSQL {
			if cluster.ManagedOperationID == op.OperationID {
				result["cluster_id"] = cluster.ID
				return 200, result
			}
		}
	}
	return 409, errProject("conflict", "original managed PostgreSQL publication is absent")
}

func (s *Server) managedPostgreSQLReadMetadata(cluster store.ProjectPostgreSQL) (store.ProjectManagedPostgreSQLSpec, error) {
	var spec store.ProjectManagedPostgreSQLSpec
	op, err := s.API.Ex.Store.GetOperation(cluster.ManagedOperationID)
	if err != nil {
		return spec, err
	}
	if op.OpType != store.OpProjectManagedPostgreSQL || op.Status != domain.OpSucceeded ||
		json.Unmarshal([]byte(op.Payload), &spec) != nil || spec.VPCID != cluster.Spec.VPCID ||
		spec.AppsSubnetID != cluster.Spec.AppsSubnetID || spec.DBSubnetID != cluster.Spec.DBSubnetID ||
		spec.AppsGroup != cluster.Spec.AppsGroup || spec.CredentialRef != cluster.Spec.CredentialRef ||
		!projectResourceID(spec.CARef) {
		return spec, &policy.Error{Code: domain.CodeUnknownState, Message: "managed PostgreSQL publication metadata unavailable"}
	}
	switch cluster.ManagedProtection {
	case "enabled":
		spec.DeletionProtection = true
	case "disabled":
		spec.DeletionProtection = false
	case "":
		// Earlier publications use the protection in their immutable create receipt.
	default:
		return spec, &policy.Error{Code: domain.CodeUnknownState, Message: "managed PostgreSQL protection unavailable"}
	}
	return spec, nil
}

func managedPostgreSQLChangeRoute(method string, parts []string, role string) bool {
	if len(parts) < 3 || len(parts) > 4 || parts[0] != "v1" || parts[1] != "project-managed-postgresql" || !projectResourceID(parts[2]) {
		return false
	}
	if len(parts) == 3 {
		return role == "owner" && (method == http.MethodPatch || method == http.MethodDelete)
	}
	if parts[3] == "retire-members" || parts[3] == "restore-standby" {
		return method == http.MethodPost && role == "owner"
	}
	return method == http.MethodPost && parts[3] == "promote" && (role == "owner" || role == "operator")
}

func (s *Server) changeManagedPostgreSQLRequest(w http.ResponseWriter, r *http.Request, id string, body map[string]any, actor string) (int, map[string]any) {
	var input struct {
		VPCID           string   `json:"vpc_id"`
		ExpectedVersion int      `json:"expected_version"`
		ClientToken     string   `json:"client_token"`
		MemberVMIDs     []string `json:"member_vm_ids,omitempty"`
		StandbyVMID     string   `json:"standby_vm_id,omitempty"`
		Protection      *bool    `json:"deletion_protection,omitempty"`
		Source          string   `json:"source_vm_id,omitempty"`
		Target          string   `json:"target_vm_id,omitempty"`
	}
	raw, err := json.Marshal(body)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err != nil || decoder.Decode(&input) != nil || r.URL.RawQuery != "" || !projectResourceID(input.VPCID) ||
		input.ExpectedVersion < 1 || input.ClientToken == "" || len(input.ClientToken) > 256 {
		return 400, errProject("usage", "managed PostgreSQL lifecycle requires an exact VPC, version and original intent")
	}
	change := &store.ProjectPostgreSQLChange{ID: id, ExpectedVersion: input.ExpectedVersion}
	switch r.Method {
	case http.MethodPatch:
		if len(body) != 4 || input.Protection == nil {
			return 400, errProject("usage", "managed PostgreSQL protection requires a boolean")
		}
		change.Protection = input.Protection
	case http.MethodDelete:
		if len(body) != 3 {
			return 400, errProject("usage", "managed PostgreSQL removal accepts only original identity")
		}
		change.Delete, change.ManagedDelete = true, true
	case http.MethodPost:
		if strings.HasSuffix(r.URL.Path, "/restore-standby") {
			if len(body) != 4 || !projectResourceID(input.StandbyVMID) {
				return 400, errProject("usage", "restore requires the original standby")
			}
			change.RestoreStandby = input.StandbyVMID
			break
		}
		if strings.HasSuffix(r.URL.Path, "/retire-members") {
			if len(body) != 4 || len(input.MemberVMIDs) == 0 || len(input.MemberVMIDs) > 2 {
				return 400, errProject("usage", "retirement requires the exact stopped members")
			}
			change.RetireVMs = input.MemberVMIDs
			break
		}
		if len(body) != 5 || !projectResourceID(input.Source) || !projectResourceID(input.Target) || input.Source == input.Target {
			return 400, errProject("usage", "managed PostgreSQL promotion requires the exact pair")
		}
		cluster, found, err := s.findManagedPostgreSQL(id, input.VPCID)
		if err != nil {
			return mapErr(err)
		}
		if !found {
			return 404, errProject("not_found", "managed PostgreSQL cluster not found")
		}
		if cluster.Version == input.ExpectedVersion && (cluster.StandbyRetired || cluster.Spec.PrimaryVMID != input.Source || cluster.Spec.StandbyVMID != input.Target) {
			return 409, errProject("conflict", "managed PostgreSQL promotion roles changed")
		}
		change.Name, change.Spec = cluster.Name, cluster.Spec
		change.Spec.PrimaryVMID, change.Spec.StandbyVMID = input.Target, input.Source
	}
	s.Project.bindIntent(body, actor)
	ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
	defer cancel()
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(105 * time.Second))
	defer func() { _ = controller.SetWriteDeadline(time.Now().Add(15 * time.Second)) }()
	op, plan, err := s.API.Ex.ExecuteProjectNetwork(ctx, store.ProjectNetworkRequest{ID: input.VPCID, PostgreSQL: change}, body["client_token"].(string))
	code, response := opResult(op, err)
	if code == 200 && plan.After != nil {
		for _, cluster := range plan.After.PostgreSQL {
			if cluster.ID == id {
				response["cluster"] = projectPostgreSQLView(cluster)
				break
			}
		}
	}
	return code, response
}

func (s *Server) findManagedPostgreSQL(id, vpcID string) (store.ProjectPostgreSQL, bool, error) {
	networks, err := s.API.Ex.Store.ProjectNetworks()
	if err != nil {
		return store.ProjectPostgreSQL{}, false, err
	}
	for _, network := range networks {
		if vpcID != "" && network.ID != vpcID {
			continue
		}
		for _, cluster := range network.PostgreSQL {
			if cluster.ID == id && cluster.ManagedOperationID != "" {
				return cluster, true, nil
			}
		}
	}
	return store.ProjectPostgreSQL{}, false, nil
}

func (s *Server) observeManagedPostgreSQLRequest(r *http.Request, id string, body map[string]any) (int, map[string]any) {
	if r.URL.RawQuery != "" || len(body) != 0 {
		return 400, errProject("usage", "managed PostgreSQL status accepts only a cluster ID")
	}
	cluster, found, err := s.findManagedPostgreSQL(id, "")
	if err != nil {
		return mapErr(err)
	}
	if !found {
		return 404, errProject("not_found", "managed PostgreSQL cluster not found")
	}
	backend, ok := s.API.Ex.ProjectNetwork.(interface {
		ObserveProjectPostgreSQLHealth(context.Context, store.ProjectPostgreSQL) (store.ManagedPostgreSQLHealth, error)
	})
	if !ok {
		return 503, errProject("unavailable", "managed PostgreSQL observation is unavailable")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	health, err := backend.ObserveProjectPostgreSQLHealth(ctx, cluster)
	if err != nil {
		return 503, errProject("unavailable", "managed PostgreSQL health is unconfirmed")
	}
	return 200, map[string]any{"cluster": projectPostgreSQLView(cluster), "health": health}
}

func (s *Server) lookupManagedPostgreSQLPromotion(r *http.Request, id string, request map[string]any, actor, role string) (code int, reply map[string]any) {
	defer func() { reply["intent_lookup_contract"] = "v1" }()
	if s.Project.ManagedPostgreSQL == nil || (role != "operator" && role != "owner") {
		return 403, errProject("policy_deny", "managed PostgreSQL promotion requires an operator")
	}
	token, _ := request["client_token"].(string)
	vpcID, _ := request["vpc_id"].(string)
	source, _ := request["source_vm_id"].(string)
	target, _ := request["target_vm_id"].(string)
	version, validVersion := request["expected_version"].(float64)
	if r.URL.RawQuery != "" || len(request) != 5 || token == "" || len(token) > 256 || !projectResourceID(vpcID) ||
		!projectResourceID(source) || !projectResourceID(target) || source == target || !validVersion || version < 1 || version != float64(int(version)) {
		return 400, errProject("usage", "managed PostgreSQL promotion lookup requires the original pair and version")
	}
	s.Project.bindIntent(request, actor)
	op, err := s.API.Ex.Store.GetOperationByClientToken(request["client_token"].(string))
	if err != nil {
		return mapErr(err)
	}
	var saved store.ProjectNetworkRequest
	if op.OpType != store.OpProjectNetwork || json.Unmarshal([]byte(op.Payload), &saved) != nil || saved.ID != vpcID ||
		saved.PostgreSQL == nil || saved.PostgreSQL.ID != id || saved.PostgreSQL.ExpectedVersion != int(version) ||
		saved.PostgreSQL.Spec.PrimaryVMID != target || saved.PostgreSQL.Spec.StandbyVMID != source {
		return 409, errProject("conflict", "managed PostgreSQL promotion lookup differs from the original operation")
	}
	return 200, map[string]any{"operation": operationSummary(op)}
}

func (s *Server) createManagedPostgreSQLRequest(w http.ResponseWriter, r *http.Request, body map[string]any, actor string) (int, map[string]any) {
	spec, token, err := s.Project.managedPostgreSQLIntent(r, body, actor)
	if err != nil {
		return mapErr(err)
	}
	profile := s.Project.ManagedPostgreSQL
	if profile.validate(s.Project.Images) != nil {
		return 403, errProject("policy_deny", "managed PostgreSQL project profile required")
	}
	if s.Project.CreateCheck == nil || s.Project.CreateCheck(profile.ImageDigest, store.ManagedPostgreSQLOSDiskGiB) != nil {
		return 503, errProject("unavailable", "managed PostgreSQL image authority unavailable")
	}
	const setupBudget = 5 * time.Minute
	ctx, cancel := context.WithTimeout(r.Context(), setupBudget)
	defer cancel()
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(setupBudget + 15*time.Second))
	defer func() { _ = controller.SetWriteDeadline(time.Now().Add(15 * time.Second)) }()
	op, cluster, err := s.API.Ex.BootstrapProjectManagedPostgreSQL(ctx, spec, token,
		executor.ProjectManagedPostgreSQLImage{Digest: profile.ImageDigest, SSHAuthorizedKeys: profile.SSHAuthorizedKeys}, profile.CredentialFiles)
	code, payload := opResult(op, err)
	if op.OperationID != "" {
		payload["operation"] = opToMap(op)
	}
	if code == 200 {
		payload["cluster"] = projectPostgreSQLView(cluster)
		payload["connection"] = map[string]any{
			"endpoint": cluster.Spec.WriteIP, "port": 5432, "database_name": spec.DatabaseName,
			"ca_ref": spec.CARef, "secret_ref": cluster.Spec.CredentialRef,
		}
	}
	return code, payload
}
