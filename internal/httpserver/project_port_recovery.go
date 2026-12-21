package httpserver

import "strings"

func validProjectPortRecoveryRequest(body map[string]any) bool {
	token, tokenOK := body["client_token"].(string)
	uuid, uuidOK := body["vm_uuid"].(string)
	if !tokenOK || strings.TrimSpace(token) == "" || len(token) > 256 || !uuidOK || !bridgeVMUUID.MatchString(uuid) {
		return false
	}
	if body["action"] != "connect" && body["action"] != "disconnect" {
		return false
	}
	if len(body) != 6 && len(body) != 7 {
		return false
	}
	for _, field := range []string{"expected_version", "expected_subnet_version", "expected_vpc_version"} {
		value, ok := body[field].(float64)
		if !ok || value < 1 || value >= 1<<53 || value != float64(int(value)) {
			return false
		}
	}
	if len(body) == 7 && body["reconcile"] != "observe" && body["reconcile"] != "undispatched" && body["reconcile"] != "cold" {
		return false
	}
	return true
}
