package httpserver

import "strings"

type ProjectBackupPort struct {
	VMID string `json:"vm_id"`
	UUID string `json:"uuid"`
}

func (p *ProjectProfile) BackupPortVMName() string {
	return "p-" + p.Policy.ID + "--git-service"
}

func (p *ProjectProfile) validBackupPortProfile() bool {
	b := p.BackupPort
	return b == nil || (projectResourceID(b.VMID) && strings.HasPrefix(b.VMID, "vm-") && bridgeVMUUID.MatchString(b.UUID))
}

func validBackupPortRequest(body map[string]any) bool {
	token, tok := body["client_token"].(string)
	_, present := body["present"].(bool)
	version, numeric := body["expected_version"].(float64)
	if !tok || strings.TrimSpace(token) == "" || len(token) > 256 || !present || !numeric ||
		version < 1 || version >= 1<<53 || version != float64(int(version)) || len(body) < 3 || len(body) > 4 {
		return false
	}
	if len(body) == 4 {
		mode, ok := body["reconcile"].(string)
		return ok && (mode == "observe" || mode == "finish")
	}
	return true
}
