package httpserver

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

const pgBackupAwaitingOwner = "postgresql_backup_awaiting_owner"

var pgBackupLabel = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}F$`)
var pgBackupOpID = regexp.MustCompile(`^op-[1-9][0-9]{0,19}$`)

type pgBackupIntent struct {
	ClusterID       string `json:"cluster_id"`
	VPCID           string `json:"vpc_id"`
	ExpectedVersion int    `json:"expected_version"`
}

func (s *Server) managedPostgreSQLBackupRequest(r *http.Request, id string, body map[string]any, actor, role string, lookup bool) (code int, reply map[string]any) {
	if lookup {
		defer func() { reply["intent_lookup_contract"] = "v1" }()
	}
	if s.Project.ManagedPostgreSQL == nil || !s.Project.ManagedPostgreSQL.BackupRequests || (role != "operator" && role != "owner") {
		return 403, errProject("policy_deny", "managed PostgreSQL backup requests are unavailable")
	}
	token, _ := body["client_token"].(string)
	vpcID, _ := body["vpc_id"].(string)
	version, _ := body["expected_version"].(float64)
	if r.URL.RawQuery != "" || len(body) != 3 || token == "" || len(token) > 256 ||
		!projectResourceID(vpcID) || version < 1 || version > 999999999 || version != float64(int(version)) {
		return 400, errProject("usage", "PostgreSQL backup requires the original request and cluster version")
	}
	request := pgBackupIntent{ClusterID: id, VPCID: vpcID, ExpectedVersion: int(version)}
	payload, err := json.Marshal(request)
	if err != nil {
		return mapErr(err)
	}
	s.Project.bindIntent(body, actor)
	bound := body["client_token"].(string)
	journal := s.API.Ex.Store
	op, err := journal.GetOperationByClientToken(bound)
	if err == nil {
		if op.OpType != store.OpManagedPostgreSQLBackupRequest || op.Payload != string(payload) {
			return 409, errProject("conflict", "PostgreSQL backup differs from the original request")
		}
		return 200, pgBackupReply(op)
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
		return 404, errProject("not_found", "managed PostgreSQL cluster not found")
	}
	if cluster.Version != request.ExpectedVersion {
		return 409, errProject("occ_conflict", "managed PostgreSQL cluster version changed")
	}
	meta, err := s.managedPostgreSQLReadMetadata(cluster)
	if err != nil {
		return mapErr(err)
	}
	if !meta.DeletionProtection {
		return 403, errProject("data_protected", "PostgreSQL backup requires a protected cluster")
	}
	op, _, err = journal.CreateOperation(store.OpManagedPostgreSQLBackupRequest, "", pgBackupAwaitingOwner, bound, string(payload), nil)
	if err != nil {
		return mapErr(err)
	}
	return 200, pgBackupReply(op)
}

func pgBackupReply(op domain.Operation) map[string]any {
	result := map[string]any{"operation": operationSummary(op)}
	if op.Status == domain.OpSucceeded {
		label, digest, found := strings.Cut(op.Stage, "@")
		if found && pgBackupLabel.MatchString(label) && projectDigest.MatchString(digest) {
			result["backup_label"] = label
			result["manifest_sha256"] = digest
		}
	}
	return result
}

// The owner acts through protected CI. Its POST records the existing archive
// receipt, so reconciliation after a lost HTTP response is a journal read.
func (s *Server) managedPostgreSQLBackupOwner(r *http.Request, id, operationID string, body map[string]any) (int, map[string]any) {
	if r.URL.RawQuery != "" {
		return 400, errProject("usage", "PostgreSQL backup owner accepts no query parameters")
	}
	journal := s.API.Ex.Store
	op, err := journal.GetOperation(operationID)
	if err != nil {
		return mapErr(err)
	}
	var request pgBackupIntent
	if op.OpType != store.OpManagedPostgreSQLBackupRequest || json.Unmarshal([]byte(op.Payload), &request) != nil || request.ClusterID != id {
		return 404, errProject("not_found", "managed PostgreSQL backup request not found")
	}
	if r.Method == http.MethodGet {
		if len(body) != 0 {
			return 400, errProject("usage", "PostgreSQL backup request read accepts no body")
		}
		result := pgBackupReply(op)
		result["request"] = request
		digest := sha256.Sum256([]byte("postgresql-backup\x00" + s.Project.Policy.Authority() + "\x00" + op.OperationID))
		result["archive_request_id"] = fmt.Sprintf("pgreq-%x", digest[:16])
		return 200, result
	}
	label, _ := body["backup_label"].(string)
	digest, _ := body["manifest_sha256"].(string)
	if len(body) != 2 || !pgBackupLabel.MatchString(label) || !projectDigest.MatchString(digest) {
		return 400, errProject("usage", "PostgreSQL backup receipt requires a label and manifest checksum")
	}
	stage := label + "@" + digest
	if op.Status == domain.OpSucceeded && op.Stage == stage {
		return 200, pgBackupReply(op)
	}
	op, err = journal.TransitionOperation(op.OperationID, store.OpTransition{
		ExpectStatus: domain.OpPending, ExpectStage: pgBackupAwaitingOwner, Status: domain.OpSucceeded, Stage: stage,
	})
	if err != nil {
		// Another protected owner call may have committed the same receipt.
		current, readErr := journal.GetOperation(operationID)
		if readErr != nil || current.OpType != store.OpManagedPostgreSQLBackupRequest || current.Status != domain.OpSucceeded || current.Stage != stage {
			return mapErr(err)
		}
		op = current
	}
	return 200, pgBackupReply(op)
}
