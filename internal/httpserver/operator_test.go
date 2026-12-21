package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

func operatorFixture(t *testing.T) *Server {
	t.Helper()
	st, e := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { st.Close() })
	ex := executor.New(st, policy.New(func() float64 { return float64(time.Now().UnixNano()) / 1e9 }), host.NewFake())
	u := &OperatorUI{Config: OperatorConfig{PublicURL: "https://clavirt.example", GitLabURL: "https://git.example", ClientID: "app", AllowedUserID: 2, DemoVMID: "demo"}, secret: "oauth-secret", client: &http.Client{Timeout: time.Second}, logins: map[string]uiLogin{}, sessions: map[string]uiSession{"session": {csrf: "csrf", userID: 2, username: "demo-reader", expires: time.Now().Add(time.Hour)}}}
	return &Server{API: &APIService{Ex: ex}, Auth: AuthConfig{Required: true, Token: "api-secret", BindHost: "127.0.0.1"}, Operator: u}
}
func operatorRequest(s *Server, method, path, body string, session, csrf bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if session {
		r.AddCookie(&http.Cookie{Name: operatorCookie, Value: "session"})
	}
	if csrf {
		r.Header.Set("Origin", s.Operator.Config.PublicURL)
		r.Header.Set("X-CSRF-Token", "csrf")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
func TestOperatorOAuthPKCEAndIdentity(t *testing.T) {
	s := operatorFixture(t)
	var challenge string
	uid := 2
	git := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			r.ParseForm()
			hash := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(hash[:]) != challenge || r.Form.Get("client_secret") != "oauth-secret" {
				t.Error("PKCE/secret mismatch")
			}
			fmt.Fprint(w, `{"access_token":"gitlab-token"}`)
		case "/api/v4/user":
			if r.Header.Get("Authorization") != "Bearer gitlab-token" {
				t.Error("missing GitLab bearer")
			}
			fmt.Fprintf(w, `{"id":%d,"username":"demo-reader"}`, uid)
		default:
			http.NotFound(w, r)
		}
	}))
	defer git.Close()
	s.Operator.Config.GitLabURL = git.URL
	s.Operator.client = git.Client()
	login := func() (*httptest.ResponseRecorder, *http.Cookie, string) {
		w := operatorRequest(s, "GET", "/ui/auth/gitlab", "", false, false)
		if w.Code != 302 {
			t.Fatal(w.Code)
		}
		loc, _ := url.Parse(w.Header().Get("Location"))
		challenge = loc.Query().Get("code_challenge")
		if loc.Query().Get("scope") != "read_user" || loc.Query().Get("code_challenge_method") != "S256" {
			t.Fatal("OAuth scope/PKCE")
		}
		return w, w.Result().Cookies()[0], loc.Query().Get("state")
	}
	callback := func(cookie *http.Cookie, state string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/ui/auth/gitlab/callback?code=code&state="+state, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	_, cookie, state := login()
	bad := callback(cookie, strings.Repeat("x", 43))
	if bad.Code != 400 {
		t.Fatal("state accepted")
	}
	w := callback(cookie, state)
	if w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	sessionCookie := w.Result().Cookies()[1]
	if !sessionCookie.Secure || !sessionCookie.HttpOnly || sessionCookie.Value == "gitlab-token" {
		t.Fatal("unsafe session cookie")
	}
	if callback(cookie, state).Code != 400 {
		t.Fatal("replayed code/state accepted")
	}
	uid = 99
	_, cookie, state = login()
	if callback(cookie, state).Code != 403 {
		t.Fatal("foreign user allowed")
	}
	_, cookie, state = login()
	s.Now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if callback(cookie, state).Code != 400 {
		t.Fatal("expired login allowed")
	}
}
func TestOperatorSessionCSRFAndRouteBoundary(t *testing.T) {
	s := operatorFixture(t)
	for _, path := range []string{"/ui/api/summary", "/ui/api/operations"} {
		if operatorRequest(s, "GET", path, "", false, false).Code != 401 {
			t.Fatal("anonymous data", path)
		}
	}
	if operatorRequest(s, "GET", "/v1/vms", "", true, false).Code != 401 {
		t.Fatal("UI cookie authorized bearer API")
	}
	if operatorRequest(s, "POST", "/ui/api/vms/vm/stop", `{}`, true, false).Code != 403 {
		t.Fatal("CSRF missing accepted")
	}
	for _, path := range []string{"/ui/create", "/ui/vms/vm/gc", "/ui/vms/vm/migrate-cold", "/ui/session"} {
		if w := operatorRequest(s, "POST", path, `{}`, true, true); w.Code != 404 {
			t.Fatal("legacy route exposed", path, w.Code)
		}
	}
	for _, path := range []string{"/ui/style.css", "/ui/login"} {
		if operatorRequest(s, "GET", path, "", false, false).Code != 200 {
			t.Fatal("login asset unavailable")
		}
	}
	page := operatorRequest(s, "GET", "/ui", "", true, false)
	if page.Code != 200 || strings.Contains(page.Body.String(), "api-secret") || !strings.Contains(page.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("page security")
	}
	if operatorRequest(s, "POST", "/ui/logout", `{}`, true, true).Code != 200 {
		t.Fatal("logout")
	}
	if operatorRequest(s, "GET", "/ui/api/session", "", true, false).Code != 401 {
		t.Fatal("logout did not revoke")
	}
	s = operatorFixture(t)
	s.Now = func() time.Time { return time.Now().Add(13 * time.Hour) }
	if operatorRequest(s, "GET", "/ui/api/session", "", true, false).Code != 401 {
		t.Fatal("expired session accepted")
	}
}
func TestOperatorPowerRetryHistoryAndReadOnlySummary(t *testing.T) {
	s := operatorFixture(t)
	for i := 0; i < 3; i++ {
		code, p := s.API.Handle("POST", "/v1/vms", map[string]any{"name": fmt.Sprint("vm-", i), "image_digest": "sha256:fixture", "config_hash": "cfg", "client_token": fmt.Sprint("private-create-", i)})
		if code != 201 {
			t.Fatal(code, p)
		}
	}
	code, p := s.API.Handle("GET", "/v1/vms", nil)
	if code != 200 {
		t.Fatal(p)
	}
	vms := p["vms"].([]any)
	vm := vms[0].(map[string]any)
	id := vm["vm_id"].(string)
	name := vm["name"].(string)
	body := fmt.Sprintf(`{"expected_version":%v,"client_token":"ui-power-11111111-1111-1111-1111-111111111111","confirm_name":%q}`, vm["version"], name)
	w := operatorRequest(s, "POST", "/ui/api/vms/"+id+"/stop", body, true, true)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	first := w.Body.String()
	// Simulate loss of the first response: lookup the original durable intent, then replay.
	recovered := operatorRequest(s, "GET", "/ui/api/intents/ui-power-11111111-1111-1111-1111-111111111111", "", true, false)
	if recovered.Code != 200 {
		t.Fatal(recovered.Body.String())
	}
	replay := operatorRequest(s, "POST", "/ui/api/vms/"+id+"/stop", body, true, true)
	if replay.Code != 200 || replay.Body.String() != first {
		t.Fatal("power not idempotent", replay.Code, replay.Body.String(), first)
	}
	stale := strings.Replace(body, "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", 1)
	staleResponse := operatorRequest(s, "POST", "/ui/api/vms/"+id+"/start", stale, true, true)
	if staleResponse.Code != 409 {
		t.Fatal("stale OCC accepted")
	}
	if op, lookupErr := s.API.Ex.Store.GetOperationByClientToken("ui-power-22222222-2222-2222-2222-222222222222"); lookupErr == nil {
		if op.Status != "failed" {
			t.Fatal("OCC rejection did not retain failed original operation", op.Status)
		}
		if operatorRequest(s, "GET", "/ui/api/intents/"+op.ClientToken, "", true, false).Code != 200 {
			t.Fatal("failed OCC intent not recoverable")
		}
	} else if !strings.Contains(staleResponse.Body.String(), `"admission_rejected":true`) {
		t.Fatal("OCC rejection not distinguished from unknown", staleResponse.Body.String())
	}
	if operatorRequest(s, "POST", "/ui/api/vms/"+id+"/start", strings.Replace(body, name, "wrong", 1), true, true).Code != 400 {
		t.Fatal("name confirmation bypass")
	}
	before, _, _ := s.API.Ex.Store.ListOperations("", "", "", "", 100)
	for i := 0; i < 2; i++ {
		w = operatorRequest(s, "GET", "/ui/api/summary", "", true, false)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"no_data"`) || strings.Contains(w.Body.String(), "private-create") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	after, _, _ := s.API.Ex.Store.ListOperations("", "", "", "", 100)
	if len(before) != len(after) {
		t.Fatal("summary mutated journal")
	}
	w = operatorRequest(s, "GET", "/ui/api/operations?limit=2", "", true, false)
	var page struct {
		Operations []map[string]any `json:"operations"`
		Next       string           `json:"next_cursor"`
	}
	json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Operations) != 2 || page.Next == "" {
		t.Fatal(w.Body.String())
	}
	for _, op := range page.Operations {
		for _, key := range []string{"payload", "client_token", "error_message"} {
			if _, ok := op[key]; ok {
				t.Fatal("history leaks", key)
			}
		}
	}
	w = operatorRequest(s, "GET", "/ui/api/operations?limit=2&cursor="+url.QueryEscape(page.Next), "", true, false)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var next struct {
		Operations []map[string]any `json:"operations"`
	}
	json.Unmarshal(w.Body.Bytes(), &next)
	for _, a := range page.Operations {
		for _, b := range next.Operations {
			if a["operation_id"] == b["operation_id"] {
				t.Fatal("page overlap")
			}
		}
	}
	for _, q := range []string{"limit=101", "status=oops", "cursor=invalid", "limit=1&limit=2", "random=1"} {
		if operatorRequest(s, "GET", "/ui/api/operations?"+q, "", true, false).Code != 400 {
			t.Fatal(q)
		}
	}
}
func TestOperatorMonitoringFreshness(t *testing.T) {
	s := operatorFixture(t)
	now := time.Now()
	stamp := fmt.Sprint(now.Unix())
	valid := true
	prom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/query" {
			if !valid {
				fmt.Fprint(w, `{"status":"success","data":{"result":[]}}`)
				return
			}
			fmt.Fprintf(w, `{"status":"success","data":{"result":[{"value":[1,"%s"]}]}}`, stamp)
			return
		}
		fmt.Fprint(w, `{"status":"success","data":{"groups":[{"rules":[`)
		for i := 0; i < 6; i++ {
			if i > 0 {
				fmt.Fprint(w, ",")
			}
			fmt.Fprintf(w, `{"name":"ClavirtDemoBackup%d","health":"ok","state":"inactive"}`, i)
		}
		fmt.Fprint(w, `]}]}}`)
	}))
	defer prom.Close()
	s.Operator.Config.PrometheusURL = prom.URL
	if s.Operator.monitoring(context.Background(), now)["state"] != "healthy" {
		t.Fatal("fresh observer not recognized")
	}
	stamp = fmt.Sprint(now.Add(-4 * time.Minute).Unix())
	if s.Operator.monitoring(context.Background(), now)["state"] != "unknown" {
		t.Fatal("stale green")
	}
	stamp = "NaN"
	if s.Operator.monitoring(context.Background(), now)["state"] != "unknown" {
		t.Fatal("NaN observer clock accepted")
	}
	valid = false
	if s.Operator.monitoring(context.Background(), now)["state"] != "unknown" {
		t.Fatal("invalid green")
	}
}
func TestOperatorConfigPrivateAndFailClosed(t *testing.T) {
	d := t.TempDir()
	secret := filepath.Join(d, "secret")
	os.WriteFile(secret, []byte("secret"), 0600)
	p := filepath.Join(d, "config")
	c := OperatorConfig{PublicURL: "https://clavirt.example", GitLabURL: "https://git.example", ClientID: "app", ClientSecretFile: secret, AllowedUserID: 2, DemoVMID: "demo", PrometheusURL: "http://127.0.0.1:9090"}
	raw, _ := json.Marshal(c)
	os.WriteFile(p, raw, 0600)
	t.Setenv("CLAVIRT_UI_CONFIG", p)
	if _, e := LoadOperatorUIFromEnv(); e != nil {
		t.Fatal(e)
	}
	os.Chmod(secret, 0644)
	if _, e := LoadOperatorUIFromEnv(); e == nil {
		t.Fatal("public secret accepted")
	}
	os.Chmod(secret, 0600)
	c.PublicURL = "http://clavirt.example"
	raw, _ = json.Marshal(c)
	os.WriteFile(p, raw, 0600)
	if _, e := LoadOperatorUIFromEnv(); e == nil {
		t.Fatal("plaintext origin accepted")
	}
}
