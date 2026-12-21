package httpserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

const pgRestoreAwaitingOwner = "postgresql_restore_awaiting_owner"

type pgRestoreSource struct {
	ClusterID       string `json:"cluster_id"`
	VPCID           string `json:"vpc_id"`
	ExpectedVersion int    `json:"expected_version"`
	TargetName      string `json:"target_name"`
	RestoreAt       string `json:"restore_at"`
}

type pgRestoreIntent struct {
	Source         pgRestoreSource                    `json:"source"`
	SourceSystemID string                             `json:"source_system_id"`
	Destination    store.ProjectManagedPostgreSQLSpec `json:"destination"`
}

func (s *Server) requestManagedPostgreSQLRestore(r *http.Request, id string, body map[string]any, actor, role string, lookup bool) (code int, reply map[string]any) {
	if lookup {
		defer func() { reply["intent_lookup_contract"] = "v1" }()
	}
	if s.Project.ManagedPostgreSQL == nil || !s.Project.ManagedPostgreSQL.RestoreRequests || (role != "operator" && role != "owner") {
		return 403, errProject("policy_deny", "managed PostgreSQL recovery requests are unavailable")
	}
	token, _ := body["client_token"].(string)
	vpcID, _ := body["vpc_id"].(string)
	version, _ := body["expected_version"].(float64)
	name, _ := body["target_name"].(string)
	at, _ := body["restore_at"].(string)
	targetTime, timeErr := time.Parse(time.RFC3339Nano, at)
	if r.URL.RawQuery != "" || len(body) != 5 || token == "" || len(token) > 256 ||
		!projectResourceID(vpcID) || version < 1 || version > 999999999 || version != float64(int(version)) ||
		!projectName.MatchString(name) || len(name) > 63 || timeErr != nil ||
		!strings.HasSuffix(at, "Z") || targetTime.After(s.now()) {
		return 400, errProject("usage", "PostgreSQL recovery requires the source version, UTC point and new cluster name")
	}
	source := pgRestoreSource{ClusterID: id, VPCID: vpcID, ExpectedVersion: int(version), TargetName: name,
		RestoreAt: targetTime.UTC().Format(time.RFC3339Nano)}
	s.Project.bindIntent(body, actor)
	bound := body["client_token"].(string)
	journal := s.API.Ex.Store
	op, err := journal.GetOperationByClientToken(bound)
	if err == nil {
		var previous pgRestoreIntent
		if op.OpType != store.OpManagedPostgreSQLRestoreRequest || json.Unmarshal([]byte(op.Payload), &previous) != nil || previous.Source != source {
			return 409, errProject("conflict", "PostgreSQL recovery differs from the original request")
		}
		return 200, pgRestoreReply(op)
	}
	var missing *policy.Error
	if lookup || !errors.As(err, &missing) || missing.Code != domain.CodeNotFound {
		return mapErr(err)
	}
	cluster, found, err := s.findManagedPostgreSQL(id, vpcID)
	if err != nil {
		return mapErr(err)
	}
	if !found {
		return 404, errProject("not_found", "managed PostgreSQL source not found")
	}
	if cluster.Version != source.ExpectedVersion || cluster.Name == name {
		return 409, errProject("occ_conflict", "source version changed or the requested target name is the source")
	}
	target, err := s.managedPostgreSQLReadMetadata(cluster)
	if err != nil {
		return mapErr(err)
	}
	if !target.DeletionProtection {
		return 403, errProject("data_protected", "PostgreSQL recovery requires a protected source")
	}
	code, observed := s.observeManagedPostgreSQLRequest(r, id, nil)
	if code != http.StatusOK {
		return code, observed
	}
	if observed["cluster"].(map[string]any)["version"] != source.ExpectedVersion {
		return 409, errProject("occ_conflict", "PostgreSQL source changed while checking recovery availability")
	}
	window := observed["health"].(store.ManagedPostgreSQLHealth).Backup
	if window == nil || window.PITRFrom <= 0 || window.PITRThrough <= window.PITRFrom ||
		targetTime.Before(time.Unix(window.PITRFrom, 0)) || targetTime.After(time.Unix(window.PITRThrough, 0)) {
		return 409, errProject("conflict", "the requested UTC point is outside the verified PostgreSQL recovery window")
	}
	target.Name = name
	if err := journal.ValidateManagedPostgreSQLRequest(target); err != nil {
		return mapErr(err)
	}
	payload, err := json.Marshal(pgRestoreIntent{Source: source, SourceSystemID: cluster.Spec.SystemIdentifier,
		Destination: target})
	if err != nil {
		return mapErr(err)
	}
	op, _, err = journal.CreateOperation(store.OpManagedPostgreSQLRestoreRequest, "", pgRestoreAwaitingOwner, bound, string(payload), nil)
	if err != nil {
		return mapErr(err)
	}
	return 200, pgRestoreReply(op)
}

func pgRestoreReply(op domain.Operation) map[string]any {
	result := map[string]any{"operation": operationSummary(op)}
	id, checksum, ok := strings.Cut(op.Stage, "@")
	if op.Status == domain.OpSucceeded && ok && managedClusterID.MatchString(id) && projectDigest.MatchString(checksum) {
		result["cluster_id"] = id
		result["restore_receipt_sha256"] = checksum
	}
	return result
}

func (s *Server) managedPostgreSQLRestoreOwner(r *http.Request, operationID string, body map[string]any, actor string) (int, map[string]any) {
	if r.URL.RawQuery != "" {
		return 400, errProject("usage", "PostgreSQL recovery owner accepts no query parameters")
	}
	journal := s.API.Ex.Store
	op, err := journal.GetOperation(operationID)
	if err != nil {
		return mapErr(err)
	}
	var intent pgRestoreIntent
	if op.OpType != store.OpManagedPostgreSQLRestoreRequest || json.Unmarshal([]byte(op.Payload), &intent) != nil {
		return 404, errProject("not_found", "managed PostgreSQL recovery request not found")
	}
	if r.Method == http.MethodGet {
		if len(body) != 0 {
			return 400, errProject("usage", "PostgreSQL recovery read accepts no body")
		}
		result := pgRestoreReply(op)
		intent.Destination.CARef, intent.Destination.CredentialRef = "", ""
		result["request"] = intent.Destination
		result["source"] = intent.Source
		result["source_system_id"] = intent.SourceSystemID
		return 200, result
	}

	id, _ := body["cluster_id"].(string)
	checksum, _ := body["restore_receipt_sha256"].(string)
	if len(body) != 2 || !managedClusterID.MatchString(id) || id == intent.Source.ClusterID || !projectDigest.MatchString(checksum) {
		return 400, errProject("usage", "PostgreSQL recovery receipt requires a distinct target and a receipt checksum")
	}
	stage := id + "@" + checksum
	if op.Status == domain.OpSucceeded && op.Stage == stage {
		return 200, pgRestoreReply(op)
	}
	target, err := s.provisionedPostgreSQLTarget(id, operationID, actor, intent.Destination)
	if err != nil {
		return mapErr(err)
	}
	if target.Spec.SystemIdentifier == intent.SourceSystemID {
		return 409, errProject("conflict", "PostgreSQL recovery target must retain its separate system identity")
	}
	op, err = journal.TransitionOperation(operationID, store.OpTransition{
		ExpectStatus: domain.OpPending, ExpectStage: pgRestoreAwaitingOwner, Status: domain.OpSucceeded, Stage: stage,
	})
	if err != nil {
		current, readErr := journal.GetOperation(operationID)
		if readErr != nil || current.OpType != store.OpManagedPostgreSQLRestoreRequest || current.Status != domain.OpSucceeded || current.Stage != stage {
			return mapErr(err)
		}
		op = current
	}
	return 200, pgRestoreReply(op)
}
