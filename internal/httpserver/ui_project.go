package httpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/provisioner"
)

// A single configured project for the existing allowed GitLab identity.
type UIProjectConfig struct {
	Endpoint  string `json:"endpoint"`
	CAFile    string `json:"ca_file"`
	TokenFile string `json:"token_file"`
	ProjectID string `json:"project_id"`
	Authority string `json:"authority_sha256"`
	Actor     string `json:"actor"`
}
type uiProjectAdapter struct {
	config UIProjectConfig
	token  string
	client *http.Client
}

func loadUIProject(c UIProjectConfig) (*uiProjectAdapter, error) {
	if !validUIURL(c.Endpoint, true) || !projectName.MatchString(c.ProjectID) || !projectDigest.MatchString(c.Authority) || !projectActor.MatchString(c.Actor) {
		return nil, fmt.Errorf("invalid UI project binding")
	}
	raw, err := fssecure.ReadOwnerOnlyFile(c.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("UI project credential unavailable/unsafe")
	}
	token := strings.TrimSpace(string(raw))
	prefix := "clavirt:" + c.ProjectID + ":" + c.Authority + ":" + c.Actor + ":"
	if !strings.HasPrefix(token, prefix) || len(strings.TrimPrefix(token, prefix)) < 32 || strings.ContainsAny(token, "\r\n\t ") {
		return nil, fmt.Errorf("UI project credential binding mismatch")
	}
	ca, err := os.ReadFile(c.CAFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("UI project CA unavailable")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &uiProjectAdapter{config: c, token: token, client: &http.Client{Timeout: 25 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (a *uiProjectAdapter) request(ctx context.Context, method, path string, body map[string]any) (int, map[string]any) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 502, nil
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.config.Endpoint+path, reader)
	if err != nil {
		return 502, nil
	}
	// No replay of a write by net/http after a failed transport.
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	client := a.client
	if method == http.MethodPost && strings.HasPrefix(path, "/v1/project-managed-postgresql/") {
		longRequest := *a.client
		longRequest.Timeout = 110 * time.Second
		client = &longRequest
	}
	resp, err := client.Do(req)
	if err != nil {
		return 502, nil
	}
	defer resp.Body.Close()
	if resp.Header.Get("X-Clavirt-Project") != a.config.ProjectID {
		return 502, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024+1))
	if err != nil || len(raw) > 2*1024*1024 || bytes.Contains(raw, []byte(a.token)) {
		return 502, nil
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return 502, nil
	}
	return resp.StatusCode, out
}
func (c UIProjectConfig) portalRole() string {
	return "viewer"
}

func (a *uiProjectAdapter) metadata(ctx context.Context) (int, map[string]any) {
	return a.metadataForRole(ctx, a.config.portalRole())
}

func (a *uiProjectAdapter) metadataForRole(ctx context.Context, role string) (int, map[string]any) {
	code, p := a.request(ctx, "GET", "/v1/project", nil)
	if code != 200 || p["project_id"] != a.config.ProjectID || p["authority_sha256"] != a.config.Authority || p["actor"] != a.config.Actor || p["role"] != role || p["managed_create_contract"] != "v2-stopped" {
		return 503, nil
	}
	return 200, p
}
func uiProjectRoute(method, path string) bool {
	parts := splitPath(path)
	if egressRoute(method, parts) != "" {
		return method != http.MethodGet // reads use the VPC inventory
	}
	if read, _ := projectALBRoute(method, parts); read {
		return true
	}
	if read, write := projectNetworkRoute(method, parts); read || write {
		return method != http.MethodDelete
	}
	if method == http.MethodPost && path == "/v1/project-network-intents/lookup" {
		return true
	}
	if len(parts) == 4 && parts[0] == "v1" && parts[1] == "project-managed-postgresql" && projectResourceID(parts[2]) {
		return method == http.MethodGet && parts[3] == "status" || method == http.MethodPost && (parts[3] == "promote" || parts[3] == "backup" || parts[3] == "restore")
	}
	if method == "GET" {
		return path == "/v1/project" || path == "/v1/project-ssh-access" || path == "/v1/vms" || path == "/v1/operations" || path == "/v1/project-postgresql" || path == "/v1/project-networks" ||
			len(parts) == 3 && parts[0] == "v1" && (parts[1] == "vms" || parts[1] == "operations" || parts[1] == "project-postgresql") && projectResourceID(parts[2])
	}
	return method == "POST" && (path == "/v1/vms" || path == "/v1/project-managed-postgresql/create-requests" || path == "/v1/operations/lookup" || len(parts) == 4 && parts[0] == "v1" && parts[1] == "vms" && projectResourceID(parts[2]) && (parts[3] == "start" || parts[3] == "stop" || parts[3] == "grow-disk" || parts[3] == "retire"))
}
func pickUIProject(src map[string]any, keys string) map[string]any {
	out := map[string]any{}
	for _, key := range strings.Fields(keys) {
		if v, ok := src[key]; ok {
			out[key] = v
		}
	}
	return out
}
func projectUINetwork(row map[string]any) map[string]any {
	view := pickUIProject(row, "id name cidr vpc_id version egress_resources")
	groups := []string{}
	if policy, ok := row["security_groups"].(map[string]any); ok {
		view["security_groups"] = pickUIProject(policy, "groups members")
		if members, ok := policy["groups"].([]any); ok {
			for _, raw := range members {
				if group, ok := raw.(map[string]any); ok {
					if name, ok := group["name"].(string); ok {
						groups = append(groups, name)
					}
				}
			}
		}
	}
	view["groups"] = groups
	return view
}

func projectUIALB(record map[string]any) map[string]any {
	view := pickUIProject(record, "id name version frontend_ip")
	targets := func(value any) []any {
		rows, _ := value.([]any)
		out := []any{}
		for _, raw := range rows {
			if row, ok := raw.(map[string]any); ok {
				out = append(out, pickUIProject(row, "vm_id port"))
			}
		}
		return out
	}
	if spec, ok := record["spec"].(map[string]any); ok {
		details := pickUIProject(spec, "vpc_id proxy_vm_id")
		routes, _ := spec["http_routes"].([]any)
		httpRoutes := []any{}
		for _, raw := range routes {
			if row, ok := raw.(map[string]any); ok {
				route := pickUIProject(row, "hostname path_prefix")
				route["targets"] = targets(row["targets"])
				httpRoutes = append(httpRoutes, route)
			}
		}
		details["http_routes"] = httpRoutes
		if ssh, ok := spec["git_ssh"].(map[string]any); ok {
			if id, _ := ssh["vm_id"].(string); id != "" {
				details["git_ssh"] = pickUIProject(ssh, "vm_id port")
			}
		}
		view["spec"] = details
	}
	return view
}

func projectUISSHKeys(p map[string]any, authority string) []map[string]string {
	rows, ok := p["keys"].([]any)
	if !ok || p["authority"] != authority || p["user"] != "ansible" || len(rows) > 16 {
		return nil
	}
	keys := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		key, ok := row.(string)
		if !ok || provisioner.ValidateSSHKeys([]string{key}) != nil {
			return nil
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(key, "ssh-ed25519 "))
		if err != nil {
			return nil
		}
		digest := sha256.Sum256(raw)
		fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
		name := "Без имени"
		keys = append(keys, map[string]string{"name": name, "fingerprint": fingerprint, "public_key": key})
	}
	return keys
}

func projectUIResponse(p map[string]any) map[string]any {
	out := pickUIProject(p, "next_cursor project_id authority_sha256 actor role ssh_access_contract managed_create_contract managed_postgresql_contract managed_postgresql_backup_contract managed_postgresql_provision_contract managed_postgresql_restore_contract backup_label cluster_id os_disk_grow_contract data_disk_grow_contract host_mode image_digests network lan_addresses quota_retention usage limits intent_lookup_contract vm_retirement_contract subnet_create_contract")
	if networks, ok := p["networks"].([]any); ok {
		rows := []any{}
		for _, raw := range networks {
			if network, ok := raw.(map[string]any); ok {
				rows = append(rows, projectUINetwork(network))
			}
		}
		out["networks"] = rows
	}
	if network, ok := p["network"].(map[string]any); ok && network["id"] != nil {
		out["network"] = projectUINetwork(network)
	}
	if record, ok := p["alb"].(map[string]any); ok {
		out["alb"] = projectUIALB(record)
	}
	if rows, ok := p["albs"].([]any); ok {
		balancers := []any{}
		for _, raw := range rows {
			if record, ok := raw.(map[string]any); ok {
				balancers = append(balancers, projectUIALB(record))
			}
		}
		out["albs"] = balancers
	}
	clusterView := func(record map[string]any) map[string]any {
		cluster := pickUIProject(record, "id name version")
		if spec, ok := record["spec"].(map[string]any); ok {
			cluster["spec"] = pickUIProject(spec, "vpc_id apps_group primary_vm_id standby_vm_id write_ip")
		}
		return cluster
	}
	if rows, ok := p["clusters"].([]any); ok {
		clusters := []any{}
		for _, item := range rows {
			if record, ok := item.(map[string]any); ok && record["managed"] == true {
				clusters = append(clusters, clusterView(record))
			}
		}
		out["clusters"] = clusters
	}
	if record, ok := p["cluster"].(map[string]any); ok && record["managed"] == true {
		out["cluster"] = clusterView(record)
	}
	if health, ok := p["health"].(map[string]any); ok {
		view := pickUIProject(health, "primary_role standby_role replay_lag_bytes")
		if backup, ok := health["backup"].(map[string]any); ok {
			view["backup"] = pickUIProject(backup, "last_backup_at operation_id first_wal last_wal")
		}
		out["health"] = view
	}
	for _, kind := range []string{"vm", "operation"} {
		keys := "vm_id name state ip version data_protected memory_mb vcpus disk_gb data_disk_gb current_data_disk_gb subnet_id"
		if kind == "operation" {
			keys = "operation_id op_type vm_id status stage error_code created_at updated_at"
		}
		if row, ok := p[kind].(map[string]any); ok {
			out[kind] = pickUIProject(row, keys)
		}
		if rows, ok := p[kind+"s"].([]any); ok {
			list := []any{}
			for _, raw := range rows {
				if row, ok := raw.(map[string]any); ok {
					list = append(list, pickUIProject(row, keys))
				}
			}
			out[kind+"s"] = list
		}
	}
	return out
}
func (s *Server) serveUIProject(w http.ResponseWriter, r *http.Request, session uiSession) bool {
	if r.URL.Path != "/ui/project" && !strings.HasPrefix(r.URL.Path, "/ui/project/") && !strings.HasPrefix(r.URL.Path, "/ui/api/project") {
		return false
	}
	a := s.Operator.project
	if a == nil || r.URL.EscapedPath() != r.URL.Path {
		http.NotFound(w, r)
		return true
	}
	// Only the per-VM history filter and its pagination cursor may pass
	// through the session adapter. Rebuild the query from validated values.
	query := ""
	if r.URL.RawQuery != "" {
		params, err := url.ParseQuery(r.URL.RawQuery)
		if r.Method != "GET" || r.URL.Path != "/ui/api/project/operations" ||
			err != nil || !projectResourceID(params.Get("vm_id")) || len(params["vm_id"]) != 1 ||
			len(params) != 1 && (len(params) != 2 || len(params["cursor"]) != 1 || params.Get("cursor") == "" || len(params.Get("cursor")) > 1024) {
			http.NotFound(w, r)
			return true
		}
		query = "?" + params.Encode()
	}
	if r.Method == "GET" {
		switch r.URL.Path {
		case "/ui/project":
			page := uiProjectHTML()
			if s.serialEnabled() {
				// xterm generates style elements for its dimensions and color palette.
				// Keep script-src and inline style attributes under the existing policy.
				const terminalStyles = "; style-src-elem 'self' 'unsafe-inline'; style-src-attr 'none'"
				w.Header().Set("Content-Security-Policy", w.Header().Get("Content-Security-Policy")+terminalStyles)
				page = strings.Replace(page, "<head>", `<head><link rel="stylesheet" href="/ui/project/xterm.css"><script src="/ui/project/xterm.js" defer></script><script src="/ui/project/addon-fit.js" defer></script>`, 1)
			}
			writeHTML(w, 200, page)
			return true
		case "/ui/project/app.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			fmt.Fprint(w, tenantJS)
			return true
		case "/ui/project/xterm.js", "/ui/project/xterm.css", "/ui/project/addon-fit.js":
			return s.serveConsoleAsset(w, r)
		case "/ui/project/style.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			fmt.Fprint(w, dashboardBaseCSS+inventoryTableCSS+tenantCSS+projectDesktopCSS)
			return true
		}
	}
	path := "/v1" + strings.TrimPrefix(r.URL.Path, "/ui/api/project")
	if !strings.HasPrefix(r.URL.Path, "/ui/api/project/") || !uiProjectRoute(r.Method, path) {
		http.NotFound(w, r)
		return true
	}
	if a.config.portalRole() == "viewer" && r.Method != http.MethodGet {
		writeJSON(w, http.StatusForbidden, errProject("policy_deny", "read-only project portal"))
		return true
	}
	var body map[string]any
	if r.Method != http.MethodGet {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		var err error
		body, err = readJSONBody(r)
		valid := err == nil
		if valid && path == "/v1/vms" {
			valid = body["start_stopped"] == true
		}
		if valid && path == "/v1/operations/lookup" {
			kind, _ := body["op_type"].(string)
			valid = kind == "create" || kind == "start" || kind == "stop" || kind == "retire" || kind == "grow-disk" || kind == "managed_postgresql_promote" || kind == "managed_postgresql_backup_request" || kind == "managed_postgresql_create_request" || kind == "managed_postgresql_restore_request"
		}
		if !valid {
			writeJSON(w, 400, errProject("usage", "invalid project UI request"))
			return true
		}
	}
	code, meta := a.metadata(r.Context())
	if code != 200 {
		writeJSON(w, 503, errProject("unavailable", "project binding unavailable; retain original intent"))
		return true
	}
	if path == "/v1/project-ssh-access" && meta["ssh_access_contract"] != "v1" {
		writeJSON(w, 403, errProject("policy_deny", "project SSH access is unavailable"))
		return true
	}
	if (path == "/v1/project-postgresql" || strings.HasPrefix(path, "/v1/project-postgresql/") || strings.HasPrefix(path, "/v1/project-managed-postgresql/")) && meta["managed_postgresql_contract"] != "v1" {
		writeJSON(w, 403, errProject("policy_deny", "managed PostgreSQL is unavailable for this project"))
		return true
	}
	if r.Method == http.MethodPost && strings.HasPrefix(path, "/v1/project-managed-postgresql/") && strings.HasSuffix(path, "/backup") && meta["managed_postgresql_backup_contract"] != "v1" {
		writeJSON(w, 403, errProject("policy_deny", "managed PostgreSQL backup requests are unavailable"))
		return true
	}
	if path == "/v1/project-managed-postgresql/create-requests" && meta["managed_postgresql_provision_contract"] != "v1" {
		writeJSON(w, 403, errProject("policy_deny", "managed PostgreSQL provisioning requests are unavailable"))
		return true
	}
	if r.Method == http.MethodPost && strings.HasPrefix(path, "/v1/project-managed-postgresql/") && strings.HasSuffix(path, "/restore") && meta["managed_postgresql_restore_contract"] != "v1" {
		writeJSON(w, 403, errProject("policy_deny", "managed PostgreSQL recovery requests are unavailable"))
		return true
	}
	payload := meta
	if path != "/v1/project" {
		if r.Method == http.MethodPost && strings.HasPrefix(path, "/v1/project-managed-postgresql/") {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(115 * time.Second))
		}
		code, payload = a.request(r.Context(), r.Method, path+query, body)
	}
	if payload == nil || code >= 300 && code < 400 || code < 200 {
		code = 502
	}
	if r.Method != http.MethodGet {
		var operationID string
		if operation, ok := payload["operation"].(map[string]any); ok {
			operationID, _ = operation["operation_id"].(string)
		}
		log.Printf("operator_ui event=project_request %s project=%q method=%s status=%d route=%q operation_id=%q", session.auditIdentity(), a.config.ProjectID, r.Method, code, path, operationID)
	}
	if code >= 400 {
		safe := errProject(projectRefusalCode(payload), "project request refused or unavailable; retain original intent")
		if payload != nil && (path == "/v1/operations/lookup" || path == "/v1/project-network-intents/lookup") && payload["intent_lookup_contract"] == "v1" {
			safe["intent_lookup_contract"] = "v1"
		}
		writeJSON(w, code, safe)
	} else if path == "/v1/project-ssh-access" {
		keys := projectUISSHKeys(payload, a.config.Authority)
		if keys == nil {
			writeJSON(w, 502, errProject("unavailable", "invalid project SSH response"))
			return true
		}
		writeJSON(w, code, map[string]any{"keys": keys})
	} else {
		writeJSON(w, code, projectUIResponse(payload))
	}
	return true
}
