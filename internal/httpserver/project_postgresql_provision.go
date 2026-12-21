package httpserver

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

const pgCreateAwaitingTerraform = "postgresql_create_awaiting_terraform"

var managedClusterID = regexp.MustCompile(`^pg-[0-9a-f]{32}$`)

func (s *Server) requestManagedPostgreSQLProvision(r *http.Request, body map[string]any, actor, role string, lookup bool) (code int, reply map[string]any) {
	if lookup {
		defer func() { reply["intent_lookup_contract"] = "v1" }()
	}
	if s.Project.ManagedPostgreSQL == nil || !s.Project.ManagedPostgreSQL.ProvisionRequests || (role != "owner" && role != "operator") {
		return 403, errProject("policy_deny", "managed PostgreSQL provisioning requests are unavailable")
	}
	spec, token, err := s.Project.managedPostgreSQLIntent(r, body, actor)
	if err != nil {
		return mapErr(err)
	}
	if !spec.DeletionProtection {
		return 403, errProject("data_protected", "managed PostgreSQL provisioning requires deletion protection")
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return mapErr(err)
	}
	journal := s.API.Ex.Store
	op, err := journal.GetOperationByClientToken(token)
	if err == nil {
		if op.OpType != store.OpManagedPostgreSQLCreateRequest || op.Payload != string(payload) {
			return 409, errProject("conflict", "PostgreSQL provisioning differs from the original request")
		}
		return 200, pgProvisionReply(op)
	}
	var missing *policy.Error
	if lookup || !errors.As(err, &missing) || missing.Code != domain.CodeNotFound {
		return mapErr(err)
	}
	if err := journal.ValidateManagedPostgreSQLRequest(spec); err != nil {
		return mapErr(err)
	}
	op, _, err = journal.CreateOperation(store.OpManagedPostgreSQLCreateRequest, "", pgCreateAwaitingTerraform, token, string(payload), nil)
	if err != nil {
		return mapErr(err)
	}
	return 200, pgProvisionReply(op)
}

func pgProvisionReply(op domain.Operation) map[string]any {
	result := map[string]any{"operation": operationSummary(op)}
	if op.Status == domain.OpSucceeded && managedClusterID.MatchString(op.Stage) {
		result["cluster_id"] = op.Stage
	}
	return result
}

// The Terraform provider derives its API token from the resource intent ID.
// Check the exact provider operation and VPC publication before completing.
func (s *Server) managedPostgreSQLProvisionOwner(r *http.Request, operationID string, body map[string]any, actor string) (int, map[string]any) {
	if r.URL.RawQuery != "" {
		return 400, errProject("usage", "PostgreSQL provisioning owner accepts no query parameters")
	}
	journal := s.API.Ex.Store
	op, err := journal.GetOperation(operationID)
	if err != nil {
		return mapErr(err)
	}
	var spec store.ProjectManagedPostgreSQLSpec
	if op.OpType != store.OpManagedPostgreSQLCreateRequest || json.Unmarshal([]byte(op.Payload), &spec) != nil {
		return 404, errProject("not_found", "managed PostgreSQL provisioning request not found")
	}
	if r.Method == http.MethodGet {
		if len(body) != 0 {
			return 400, errProject("usage", "PostgreSQL provisioning read accepts no body")
		}
		result := pgProvisionReply(op)
		spec.CARef, spec.CredentialRef = "", ""
		result["request"] = spec
		return 200, result
	}

	id, _ := body["cluster_id"].(string)
	if len(body) != 1 || !managedClusterID.MatchString(id) {
		return 400, errProject("usage", "PostgreSQL provisioning receipt requires the exact cluster ID")
	}
	if op.Status == domain.OpSucceeded && op.Stage == id {
		return 200, pgProvisionReply(op)
	}

	if _, err := s.provisionedPostgreSQLTarget(id, op.OperationID, actor, spec); err != nil {
		return mapErr(err)
	}
	op, err = journal.TransitionOperation(op.OperationID, store.OpTransition{
		ExpectStatus: domain.OpPending, ExpectStage: pgCreateAwaitingTerraform, Status: domain.OpSucceeded, Stage: id,
	})
	if err != nil {
		current, readErr := journal.GetOperation(operationID)
		if readErr != nil || current.OpType != store.OpManagedPostgreSQLCreateRequest || current.Status != domain.OpSucceeded || current.Stage != id {
			return mapErr(err)
		}
		op = current
	}
	return 200, pgProvisionReply(op)
}

// The target must be the resource published by the exact provider intent.
func (s *Server) provisionedPostgreSQLTarget(id, operationID, actor string, spec store.ProjectManagedPostgreSQLSpec) (store.ProjectPostgreSQL, error) {
	var result store.ProjectPostgreSQL
	journal := s.API.Ex.Store
	tfIntent, _ := json.Marshal([]string{string(store.OpProjectManagedPostgreSQL), operationID})
	token := map[string]any{"client_token": fmt.Sprintf("tf-v1-%x", sha256.Sum256(tfIntent))}
	s.Project.bindIntent(token, actor)
	applied, err := journal.LookupManagedPostgreSQL(spec, token["client_token"].(string))
	if err != nil {
		return result, err
	}
	cluster, found, err := s.findManagedPostgreSQL(id, spec.VPCID)
	if err != nil {
		return result, err
	}
	if !found || applied.Status != domain.OpSucceeded || cluster.ManagedOperationID != applied.OperationID {
		return result, &policy.Error{Code: domain.CodeConflict, Message: "PostgreSQL publication differs from the original Terraform request"}
	}
	metadata, err := s.managedPostgreSQLReadMetadata(cluster)
	if err != nil {
		return result, err
	}
	if !metadata.DeletionProtection {
		return result, &policy.Error{Code: domain.CodeDataProtected, Message: "managed PostgreSQL provisioning requires deletion protection"}
	}
	return cluster, nil
}
