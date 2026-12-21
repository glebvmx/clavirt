package httpserver

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

// Fuller UI pages are API-only HTML (Python UiService parity). No parallel UX redesign.

func (s *Server) serveUIPages(w http.ResponseWriter, r *http.Request, path string) {
	parts := splitPath(path)
	if r.Method == http.MethodGet && (path == "/ui" || path == "/ui/") {
		writeHTML(w, 200, s.renderList())
		return
	}
	if r.Method == http.MethodGet && eq(parts, "ui", "create") {
		writeHTML(w, 200, s.renderCreate(""))
		return
	}
	if r.Method == http.MethodPost && eq(parts, "ui", "create") {
		s.handleUICreate(w, r)
		return
	}
	// Cold migrate UI (G6): plan/dry-run + execute/resume — no wipe/promote/autofailover.
	if len(parts) == 4 && parts[0] == "ui" && parts[1] == "vms" && parts[3] == "migrate-cold" {
		if r.Method == http.MethodGet {
			writeHTML(w, 200, s.renderColdMigrate(parts[2], "", nil))
			return
		}
		if r.Method == http.MethodPost {
			s.handleUIColdMigrate(w, r, parts[2])
			return
		}
	}
	if r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "ui" && parts[1] == "operations" {
		writeHTML(w, 200, s.renderOperation(parts[2]))
		return
	}
	if r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "ui" && parts[1] == "vms" {
		writeHTML(w, 200, s.renderDetail(parts[2], ""))
		return
	}
	if r.Method == http.MethodPost && len(parts) == 4 && parts[0] == "ui" && parts[1] == "vms" {
		s.handleUIAction(w, r, parts[2], parts[3])
		return
	}
	http.NotFound(w, r)
}

func writeHTML(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

func uiPage(title, body string) string {
	return fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>CLAVIRT — %s</title>
<style>
body{font-family:ui-sans-serif,system-ui,sans-serif;margin:1.5rem;max-width:960px;line-height:1.4}
table{border-collapse:collapse;width:100%%;margin:1rem 0}
th,td{border:1px solid #ccc;padding:.4rem .55rem;text-align:left;vertical-align:top}
.badge{display:inline-block;padding:.1rem .4rem;border-radius:4px;background:#eee;font-size:.85em}
.data{background:#fde8e8}.muted{color:#555}form.inline{display:inline}
nav a{margin-right:1rem}pre{background:#f6f6f6;padding:.75rem;overflow:auto}
</style></head><body>
<nav><strong>CLAVIRT</strong> <a href="/ui">VMs</a><a href="/ui/create">Create</a><a href="/healthz">healthz</a></nav>
<h1>%s</h1>
%s
<p class="muted">Ordinary VMs become eligible for cleanup after %d hours in quarantine. Restore is available until cleanup.</p>
</body></html>`, html.EscapeString(title), html.EscapeString(title), body, domain.QuarantineRetentionSeconds/3600)
}

func (s *Server) renderList() string {
	_, payload := s.API.Handle(http.MethodGet, "/v1/vms", nil)
	rawVMs, _ := payload["vms"].([]any)
	var rows strings.Builder
	for _, item := range rawVMs {
		vm, _ := item.(map[string]any)
		id := str(vm["vm_id"])
		name := str(vm["name"])
		state := str(vm["state"])
		ip := str(vm["ip"])
		prot := "—"
		if boolAny(vm["data_protected"]) {
			prot = "data"
		}
		q := ""
		if vm["quarantine_started_at"] != nil {
			q = fmt.Sprintf("started=%v", vm["quarantine_started_at"])
		}
		cls := ""
		if prot == "data" {
			cls = " class='data'"
		}
		rows.WriteString(fmt.Sprintf(
			"<tr><td><a href='/ui/vms/%s'>%s</a></td><td>%s</td><td%s>%s</td><td>%s</td><td>%s</td></tr>",
			html.EscapeString(id), html.EscapeString(name), html.EscapeString(state),
			cls, html.EscapeString(prot), html.EscapeString(ip), html.EscapeString(q),
		))
	}
	if rows.Len() == 0 {
		rows.WriteString("<tr><td colspan=5 class='muted'>No VMs</td></tr>")
	}
	body := "<table><tr><th>Name</th><th>State</th><th>Protection</th><th>IP</th><th>Quarantine</th></tr>" +
		rows.String() + "</table>"
	return uiPage("VM list", body)
}

func (s *Server) renderCreate(notice string) string {
	noticeHTML := ""
	if notice != "" {
		noticeHTML = "<pre>" + html.EscapeString(notice) + "</pre>"
	}
	body := noticeHTML + `
<form method="post" action="/ui/create">
<label>name <input name="name" required/></label><br/>
<label>image_digest <input name="image_digest" required/></label><br/>
<label>config_hash <input name="config_hash" required/></label><br/>
<label>ip <input name="ip"/></label><br/>
<label>data_volume_path <input name="data_volume_path"/></label><br/>
<label><input type="checkbox" name="data_protected" value="1"/> data protected</label><br/>
<button type="submit">Create via API policy</button>
</form>`
	return uiPage("Create VM", body)
}

func (s *Server) renderDetail(vmID, notice string) string {
	code, payload := s.API.Handle(http.MethodGet, "/v1/vms/"+vmID, nil)
	if code != 200 {
		return uiPage("VM", "<pre>"+html.EscapeString(fmt.Sprint(payload))+"</pre>")
	}
	vm, _ := payload["vm"].(map[string]any)
	noticeHTML := ""
	if notice != "" {
		noticeHTML = "<pre>" + html.EscapeString(notice) + "</pre>"
	}
	gens := ""
	if arr, ok := vm["generations"].([]any); ok {
		for _, g := range arr {
			m, _ := g.(map[string]any)
			gid := str(m["generation_id"])
			if len(gid) > 8 {
				gid = gid[:8]
			}
			gens += fmt.Sprintf("<li>%s… digest=%s cfg=%s active=%v</li>",
				html.EscapeString(gid), html.EscapeString(str(m["image_digest"])),
				html.EscapeString(str(m["config_hash"])), m["active"])
		}
	}
	if gens == "" {
		gens = "<li class=muted>none</li>"
	}
	vols := ""
	if arr, ok := vm["volumes"].([]any); ok {
		for _, v := range arr {
			m, _ := v.(map[string]any)
			badge := ""
			if boolAny(m["data_protected"]) {
				badge = " <span class=badge data>data</span>"
			}
			vols += fmt.Sprintf("<li>%s %s%s</li>",
				html.EscapeString(str(m["kind"])), html.EscapeString(str(m["path"])), badge)
		}
	}
	if vols == "" {
		vols = "<li class=muted>none</li>"
	}
	ver := str(vm["version"])
	state := str(vm["state"])
	idEsc := html.EscapeString(vmID)
	var actions strings.Builder
	if (state == "active" || state == "stopped") && !boolAny(vm["data_protected"]) {
		actions.WriteString(fmt.Sprintf(
			`<form class="inline" method="post" action="/ui/vms/%s/quarantine">
<input type="hidden" name="expected_version" value="%s"/>
<button type="submit">Quarantine</button></form>`, idEsc, html.EscapeString(ver)))
	}
	if state == "quarantined" {
		actions.WriteString(fmt.Sprintf(
			`<form class="inline" method="post" action="/ui/vms/%s/restore">
<input type="hidden" name="expected_version" value="%s"/>
<button type="submit">Restore</button></form>`, idEsc, html.EscapeString(ver)))
		actions.WriteString(fmt.Sprintf(
			`<form class="inline" method="post" action="/ui/vms/%s/gc">
<input type="hidden" name="expected_version" value="%s"/>
<button type="submit">GC if due</button></form>`, idEsc, html.EscapeString(ver)))
	}
	if state == "active" || state == "stopped" {
		actions.WriteString(fmt.Sprintf(
			`<form method="post" action="/ui/vms/%s/replace-generation">
<input type="hidden" name="expected_version" value="%s"/>
<label>image_digest <input name="image_digest" required/></label>
<label>config_hash <input name="config_hash" required/></label>
<button type="submit">Replace generation</button></form>`, idEsc, html.EscapeString(ver)))
	}
	actions.WriteString(fmt.Sprintf(
		`<form class="inline" method="post" action="/ui/vms/%s/unprotect">
<button type="submit">Attempt remove data flag (denied)</button></form>`, idEsc))
	actions.WriteString(fmt.Sprintf(
		` <a class="badge" href="/ui/vms/%s/migrate-cold">Cold migrate…</a>`, idEsc))

	dataBadge := ""
	if boolAny(vm["data_protected"]) {
		dataBadge = `<span class="badge data">data</span>`
	}
	body := fmt.Sprintf(`%s
<p>id=%s state=<span class="badge">%s</span> version=%s %s</p>
<p>quarantine_started_at=%v reserved_name=%s reserved_ip=%s</p>
<h2>Generations</h2><ul>%s</ul>
<h2>Volumes</h2><ul>%s</ul>
<h2>Actions</h2>%s`,
		noticeHTML,
		html.EscapeString(str(vm["vm_id"])), html.EscapeString(state), html.EscapeString(ver), dataBadge,
		vm["quarantine_started_at"], html.EscapeString(str(vm["reserved_name"])), html.EscapeString(str(vm["reserved_ip"])),
		gens, vols, actions.String(),
	)
	return uiPage("VM "+str(vm["name"]), body)
}

// coldMigrateDestOptions HTML <option> list from executor allowlist (node-b only for v1).
func coldMigrateDestOptions(selected string) string {
	var b strings.Builder
	for name := range executor.ColdMigrateAllowedDestNodes {
		sel := ""
		if name == selected || (selected == "" && name == "node-b") {
			sel = " selected"
		}
		b.WriteString(fmt.Sprintf(`<option value="%s"%s>%s</option>`,
			html.EscapeString(name), sel, html.EscapeString(name)))
	}
	return b.String()
}

func (s *Server) renderColdMigrate(vmID, notice string, lastOp map[string]any) string {
	code, payload := s.API.Handle(http.MethodGet, "/v1/vms/"+vmID, nil)
	if code != 200 {
		return uiPage("Cold migrate", "<pre>"+html.EscapeString(fmt.Sprint(payload))+"</pre>")
	}
	vm, _ := payload["vm"].(map[string]any)
	ver := str(vm["version"])
	state := str(vm["state"])
	name := str(vm["name"])
	idEsc := html.EscapeString(vmID)
	noticeHTML := ""
	if notice != "" {
		noticeHTML = "<pre>" + html.EscapeString(notice) + "</pre>"
	}
	opHTML := ""
	if lastOp != nil {
		opID := str(lastOp["operation_id"])
		opHTML = fmt.Sprintf(
			`<h2>Last operation</h2><p>status=<span class="badge">%s</span> stage=%s
<a href="/ui/operations/%s">open status</a></p><pre>%s</pre>`,
			html.EscapeString(str(lastOp["status"])), html.EscapeString(str(lastOp["stage"])),
			html.EscapeString(opID), html.EscapeString(fmt.Sprint(lastOp)))
	}
	plan := fmt.Sprintf(`
<div class="plan">
<h2>Cold migrate</h2>
<ul>
<li><strong>Plan:</strong> POST <code>/v1/vms/…/migrate-cold/plan</code> — verifiable dry-run (no journal, no host effect).</li>
<li><strong>Execute/resume:</strong> POST <code>/v1/vms/…/migrate-cold</code> with same <code>idempotency_key</code> + OCC.</li>
<li><strong>Source retain:</strong> source disks stay until explicit cleanup ACCEPT (wipe not offered here).</li>
<li><strong>Dest:</strong> allowlist <code>node-b</code> only; foreign dest refused.</li>
<li><strong>Dest define:</strong> define-only; no auto-start / promote / autofailover.</li>
</ul>
<p class="muted">No wipe / cleanup-source / promote / autofailover controls on this page.</p>
<p>VM <strong>%s</strong> id=%s state=<span class="badge">%s</span> version=%s</p>
</div>`, html.EscapeString(name), idEsc, html.EscapeString(state), html.EscapeString(ver))

	body := noticeHTML + plan + opHTML + fmt.Sprintf(`
<form method="post" action="/ui/vms/%s/migrate-cold">
<input type="hidden" name="expected_version" value="%s"/>
<label>dest_node <select name="dest_node" required>%s</select></label><br/>
<label>idempotency_key <input name="idempotency_key" required placeholder="unique-per-attempt-or-resume"/></label><br/>
<label>source_node <input name="source_node" placeholder="optional journal hint"/></label><br/>
<label><input type="radio" name="mode" value="plan" checked/> Plan (API dry-run — verifiable plan JSON)</label><br/>
<label><input type="radio" name="mode" value="execute"/> Execute / resume via POST /v1/vms/…/migrate-cold</label><br/>
<button type="submit">Submit</button>
</form>
<p><a href="/ui/vms/%s">← back to VM</a></p>`,
		idEsc, html.EscapeString(ver), coldMigrateDestOptions("node-b"), idEsc)
	return uiPage("Cold migrate", body)
}

func (s *Server) renderOperation(opID string) string {
	code, payload := s.API.Handle(http.MethodGet, "/v1/operations/"+opID, nil)
	body := fmt.Sprintf(`<p><a href="/ui">VMs</a></p><pre>%s</pre>`, html.EscapeString(fmt.Sprint(payload)))
	if code != 200 {
		return uiPage("Operation", body)
	}
	return uiPage("Operation "+opID, body)
}

func (s *Server) handleUIColdMigrate(w http.ResponseWriter, r *http.Request, vmID string) {
	if err := r.ParseForm(); err != nil {
		writeHTML(w, 400, s.renderColdMigrate(vmID, "invalid form", nil))
		return
	}
	mode := r.Form.Get("mode")
	dest := strings.TrimSpace(r.Form.Get("dest_node"))
	key := strings.TrimSpace(r.Form.Get("idempotency_key"))
	src := strings.TrimSpace(r.Form.Get("source_node"))
	expected, _ := strconv.Atoi(r.Form.Get("expected_version"))
	if _, ok := executor.ColdMigrateAllowedDestNodes[dest]; !ok {
		writeHTML(w, 400, s.renderColdMigrate(vmID, "dest_node not in allowlist (node-b only)", nil))
		return
	}
	body := map[string]any{
		"dest_node":        dest,
		"idempotency_key":  key,
		"expected_version": expected,
	}
	if src != "" {
		body["source_node"] = src
	}
	if mode != "execute" {
		code, payload := s.API.Handle(http.MethodPost, "/v1/vms/"+vmID+"/migrate-cold/plan", body)
		planJSON, _ := json.MarshalIndent(payload, "", "  ")
		notice := fmt.Sprintf("PLAN dry-run HTTP %d (journal_effect=false host_effect=false)\n%s", code, string(planJSON))
		writeHTML(w, code, s.renderColdMigrate(vmID, notice, nil))
		return
	}
	if key == "" {
		writeHTML(w, 400, s.renderColdMigrate(vmID, "idempotency_key required for execute/resume", nil))
		return
	}
	code, payload := s.API.Handle(http.MethodPost, "/v1/vms/"+vmID+"/migrate-cold", body)
	var lastOp map[string]any
	if op, ok := payload["operation"].(map[string]any); ok {
		lastOp = op
	}
	notice := fmt.Sprintf("HTTP %d %v", code, payload)
	writeHTML(w, code, s.renderColdMigrate(vmID, notice, lastOp))
}

func (s *Server) handleUICreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeHTML(w, 400, s.renderCreate("invalid form"))
		return
	}
	body := map[string]any{
		"name":             r.Form.Get("name"),
		"image_digest":     r.Form.Get("image_digest"),
		"config_hash":      r.Form.Get("config_hash"),
		"data_protected":   r.Form.Get("data_protected") == "1",
	}
	if ip := r.Form.Get("ip"); ip != "" {
		body["ip"] = ip
	}
	if p := r.Form.Get("data_volume_path"); p != "" {
		body["data_volume_path"] = p
	}
	code, payload := s.API.Handle(http.MethodPost, "/v1/vms", body)
	if code < 300 {
		vm, _ := payload["vm"].(map[string]any)
		id := str(vm["vm_id"])
		w.Header().Set("Location", "/ui/vms/"+id)
		w.WriteHeader(303)
		return
	}
	writeHTML(w, 200, s.renderCreate(fmt.Sprint(payload)))
}

func (s *Server) handleUIAction(w http.ResponseWriter, r *http.Request, vmID, action string) {
	if err := r.ParseForm(); err != nil {
		writeHTML(w, 400, s.renderDetail(vmID, "invalid form"))
		return
	}
	expected, _ := strconv.Atoi(r.Form.Get("expected_version"))
	var code int
	var payload map[string]any
	switch action {
	case "quarantine":
		code, payload = s.API.Handle(http.MethodPost, "/v1/vms/"+vmID+"/quarantine", map[string]any{"expected_version": expected})
	case "restore":
		code, payload = s.API.Handle(http.MethodPost, "/v1/vms/"+vmID+"/restore", map[string]any{"expected_version": expected})
	case "gc":
		code, payload = s.API.Handle(http.MethodPost, "/v1/vms/"+vmID+"/gc", map[string]any{"expected_version": expected})
	case "replace-generation":
		code, payload = s.API.Handle(http.MethodPost, "/v1/vms/"+vmID+"/replace-generation", map[string]any{
			"expected_version": expected,
			"image_digest":     r.Form.Get("image_digest"),
			"config_hash":      r.Form.Get("config_hash"),
		})
	case "unprotect":
		code, payload = s.API.Handle(http.MethodPost, "/v1/vms/"+vmID+"/unprotect", map[string]any{})
	default:
		writeHTML(w, 404, uiPage("UI", "unknown action"))
		return
	}
	// Propagate deny/error status (data-protected unprotect must not look like success).
	if code >= 400 {
		writeHTML(w, code, s.renderDetail(vmID, fmt.Sprint(payload)))
		return
	}
	writeHTML(w, 200, s.renderDetail(vmID, fmt.Sprint(payload)))
}

func str(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	default:
		return fmt.Sprint(v)
	}
}

func boolAny(v any) bool {
	b, _ := v.(bool)
	return b
}
