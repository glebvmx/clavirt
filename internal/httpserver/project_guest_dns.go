package httpserver

import (
	"encoding/json"
	"net/http"

	"github.com/glebvmx/clavirt/internal/domain"
)

func (s *Server) projectGuestDNS(r *http.Request, parts []string, body map[string]any, actor string) (int, map[string]any) {
	rollback := len(parts) == 5 && (parts[4] == "rollback" || parts[4] == "verify-rollback")
	abort := len(parts) == 5 && (parts[4] == "abort-before" || parts[4] == "verify-abort-before")
	expectedFields := 5
	if rollback || abort {
		expectedFields = 6
	}
	if r.URL.RawQuery != "" || len(body) != expectedFields {
		return 400, errBody(domain.CodeUsage, "guest DNS requires checksum, DNS lists, version and client token", nil)
	}
	for key := range body {
		if key != "before_sha256" && key != "old_dns" && key != "new_dns" && key != "expected_version" && key != "client_token" && (!rollback || key != "rollback_token") && (!abort || key != "abort_token") {
			return 400, errBody(domain.CodeUsage, "unknown guest DNS field", nil)
		}
	}
	version, versionErr := expectVersion(body)
	checksum, ok := body["before_sha256"].(string)
	token, tokenOK := body["client_token"].(string)
	if versionErr != nil || !ok || !tokenOK || token == "" || len(token) > 256 {
		return 400, errBody(domain.CodeUsage, "invalid guest DNS request", nil)
	}
	rawOld, err := json.Marshal(body["old_dns"])
	if err != nil {
		return 400, errBody(domain.CodeUsage, "invalid DNS list", nil)
	}
	rawNew, err := json.Marshal(body["new_dns"])
	if err != nil {
		return 400, errBody(domain.CodeUsage, "invalid DNS list", nil)
	}
	var oldDNS, newDNS []string
	if json.Unmarshal(rawOld, &oldDNS) != nil || json.Unmarshal(rawNew, &newDNS) != nil {
		return 400, errBody(domain.CodeUsage, "invalid DNS list", nil)
	}
	if rollback {
		rollbackToken, ok := body["rollback_token"].(string)
		if !ok || rollbackToken == "" || rollbackToken == token || len(rollbackToken) > 256 {
			return 400, errBody(domain.CodeUsage, "rollback intent token required", nil)
		}
		rollbackToken = "guest-dns-rollback:" + s.Project.intentToken(actor, rollbackToken)
		s.Project.bindIntent(body, actor)
		op, err := s.API.Ex.RollbackGuestDNS(r.Context(), parts[2], checksum, body["client_token"].(string), rollbackToken, oldDNS, newDNS, version, parts[4] == "verify-rollback")
		return opResult(op, err)
	}
	if abort {
		abortToken, ok := body["abort_token"].(string)
		if !ok || abortToken == "" || abortToken == token || len(abortToken) > 256 {
			return 400, errBody(domain.CodeUsage, "abort intent token required", nil)
		}
		abortToken = "guest-dns-abort-before:" + s.Project.intentToken(actor, abortToken)
		s.Project.bindIntent(body, actor)
		op, err := s.API.Ex.AbortBeforeGuestDNS(r.Context(), parts[2], checksum, body["client_token"].(string), abortToken, oldDNS, newDNS, version, parts[4] == "verify-abort-before")
		return opResult(op, err)
	}
	s.Project.bindIntent(body, actor)
	op, err := s.API.Ex.ConfigureGuestDNS(r.Context(), parts[2], checksum, body["client_token"].(string), oldDNS, newDNS, version, len(parts) == 5)
	return opResult(op, err)
}
