package httpserver

import (
	"context"
	"net/http"
	"time"
)

const backupRequestBudget = 24 * time.Hour
const backupResponseBudget = 60 * time.Second

func coldBackupRequest(method, path string) bool {
	p := splitPath(path)
	return method == http.MethodPost && (len(p) == 4 || len(p) == 5 && (p[4] == "resume" || p[4] == "abort")) && p[0] == "v1" && p[1] == "vms" && p[3] == "backup-cold"
}

// Only authenticated backup requests get a longer operation deadline. The
// ordinary server WriteTimeout and other routes stay unchanged. A writer
// unable to enforce this deadline is refused before operation admission.
func backupRequestContext(w http.ResponseWriter, r *http.Request) (context.Context, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(r.Context(), backupRequestBudget)
	err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(backupRequestBudget + backupResponseBudget))
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return ctx, cancel, nil
}

func coldRestoreRequest(method, path string) bool {
	p := splitPath(path)
	if method != http.MethodPost || len(p) < 4 || len(p) > 5 || p[0] != "v1" || p[1] != "vms" || p[3] != "restore-cold" {
		return false
	}
	if len(p) == 4 {
		return true
	}
	switch p[4] {
	case "resume", "define", "complete", "abort":
		return true
	}
	return false
}

func coldRecoveryRequest(method, path string) bool {
	p := splitPath(path)
	if method != http.MethodPost || len(p) < 4 || len(p) > 5 || p[0] != "v1" || p[1] != "vms" || p[3] != "recover-cold" {
		return false
	}
	if len(p) == 4 {
		return true
	}
	switch p[4] {
	case "seal-source", "retire-target", "prepare", "stage", "copy", "define", "complete", "abort":
		return true
	}
	return false
}
