package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glebvmx/clavirt/internal/host"
)

func TestNodeOverviewSessionsAndInventory(t *testing.T) {
	s := operatorFixture(t)
	u := s.Operator
	u.Config.ProjectOnly = true
	u.Config.Project = &UIProjectConfig{Actor: "local-ui"}
	u.Config.LocalTokenFile = "local fixture"
	u.Config.ViewerTokenFile = "viewer fixture"
	u.localKey = sha256.Sum256([]byte("project-key"))
	u.viewerKey = sha256.Sum256([]byte("viewer-key"))
	makeProject := func(id, role string, failNetworks bool) *uiProjectAdapter {
		t.Helper()
		authority := strings.Repeat("a", 64)
		api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-viewer-secret" {
				t.Error("unexpected node overview API request", r.Method, r.URL.Path)
			}
			w.Header().Set("X-Clavirt-Project", id)
			var body any
			switch r.URL.Path {
			case "/v1/project":
				body = map[string]string{"project_id": id, "authority_sha256": authority,
					"actor": "portal-view", "role": role, "managed_create_contract": "v2-stopped"}
			case "/v1/vms":
				body = map[string]any{"vms": []map[string]string{{"libvirt_uuid": id + "-uuid", "paths": "private.xml"}}}
			case "/v1/project-networks":
				if failNetworks {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				body = map[string]any{"networks": []nodeNetwork{
					{ID: "net-alpha", Name: "Main VPC", CIDR: "10.9.0.0/24"},
					{ID: "net-subnet", Name: "Private subnet", CIDR: "10.9.0.0/28", VPCID: "net-alpha"},
					{ID: "net-empty", Name: "Empty VPC", CIDR: "10.9.1.0/24"},
				}}
			default:
				t.Error("unexpected API path", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(body)
		}))
		t.Cleanup(api.Close)
		return &uiProjectAdapter{config: UIProjectConfig{ProjectID: id, Authority: authority, Actor: "portal-view", Endpoint: api.URL},
			client: api.Client(), token: "fixture-viewer-secret"}
	}
	u.nodeProjects = []*uiProjectAdapter{makeProject("alpha", "viewer", false), makeProject("beta", "viewer", true), makeProject("wrong-role", "operator", false)}
	s.OperatorDomains = func(context.Context) ([]host.LookupResult, error) {
		return []host.LookupResult{
			{Present: true, Name: "p-alpha--Stopped guest", UUID: "alpha-uuid", State: "shutoff"},
			{Present: true, Name: "Project guest", UUID: "beta-uuid", State: "running"},
			{Present: true, Name: "Wrong role guest", UUID: "wrong-role-uuid", State: "running"},
			{Present: true, Name: "<system domain>", UUID: "host-uuid", State: "running"},
		}, errors.New("another domain disappeared")
	}
	now := time.Now()
	s.Now = func() time.Time { return now }
	userID := 9
	git := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			fmt.Fprint(w, `{"access_token":"fixture-token"}`)
		case "/api/v4/user":
			fmt.Fprintf(w, `{"id":%d,"username":"demo-reader"}`, userID)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(git.Close)
	u.Config.GitLabURL, u.client = git.URL, git.Client()
	request := func(method, path, form string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", u.Config.PublicURL)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	login := func() *httptest.ResponseRecorder {
		start := request("GET", "/ui/auth/gitlab", "", nil)
		redirect, err := url.Parse(start.Header().Get("Location"))
		if start.Code != http.StatusFound || err != nil {
			t.Fatalf("OAuth start: %d", start.Code)
		}
		return request("GET", "/ui/auth/gitlab/callback?code=x&state="+redirect.Query().Get("state"), "", start.Result().Cookies()[0])
	}
	form := request("GET", "/ui/login", "", nil).Body.String()
	if !strings.Contains(form, `action="/ui/auth/local"`) || !strings.Contains(form, `action="/ui/auth/local-viewer"`) ||
		!strings.Contains(form, "/ui/auth/gitlab") || strings.Contains(form, "Internal-SSO") {
		t.Fatal("node login choices missing")
	}
	if w := login(); w.Code != http.StatusForbidden {
		t.Fatal("same username with the wrong GitLab ID was accepted", w.Code)
	}
	userID = 2
	w := login()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/node" {
		t.Fatal("GitLab login did not open the node overview", w.Code)
	}
	cookie := w.Result().Cookies()[1]
	w = request("GET", "/ui/node", "", cookie)
	body := w.Body.String()
	for _, want := range []string{">Stopped guest<", "Выключена", "Работает", "alpha-uuid", "beta-uuid", "host-uuid", "&lt;system domain&gt;",
		`href="/ui/node/style.css"`, `class="vm-card"`, `href="/ui/login">Вход оператора`,
		"Main VPC", "Private subnet", "Empty VPC", "Данные проектов неполны", "<strong>beta</strong>", "<strong>wrong-role</strong>",
		"Физический список VM неполон"} {
		if w.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("node overview missing %q", want)
		}
	}
	for _, secret := range []string{"fixture-viewer-secret", "private.xml", "<system domain>", "p-alpha--Stopped guest"} {
		if strings.Contains(body, secret) {
			t.Errorf("node overview leaked %q", secret)
		}
	}
	style := request("GET", "/ui/node/style.css", "", cookie)
	if style.Code != http.StatusOK || !strings.Contains(style.Body.String(), ".vm-card") ||
		!strings.Contains(style.Body.String(), "max-width:1120px") {
		t.Fatal("node view did not receive the project styles")
	}
	for _, path := range []string{"/ui/project", "/ui/api/project/vms", "/ui/api/serial/session", "/ui/api/summary"} {
		if w := request("GET", path, "", cookie); w.Code != http.StatusNotFound {
			t.Errorf("GitLab viewer reached %s: %d", path, w.Code)
		}
	}
	csrfMatch := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if len(csrfMatch) != 2 {
		t.Fatal("logout token missing")
	}
	r := httptest.NewRequest("POST", "/ui/api/project/vms/vm-1/start", nil)
	r.AddCookie(cookie)
	r.Header.Set("Origin", u.Config.PublicURL)
	r.Header.Set("X-CSRF-Token", csrfMatch[1])
	res := httptest.NewRecorder()
	s.Handler().ServeHTTP(res, r)
	if res.Code != http.StatusNotFound {
		t.Fatal("GitLab viewer reached project power route")
	}
	if w := request("POST", "/ui/logout", "csrf="+csrfMatch[1], cookie); w.Code != http.StatusSeeOther {
		t.Fatal("viewer logout failed", w.Code)
	}
	if w := request("GET", "/ui/node", "", cookie); w.Header().Get("Location") != "/ui/login" {
		t.Fatal("logout left the node session active")
	}
	// The configured personal account can enter project mode while the node
	// overview keeps its separate local viewer login.
	u.Config.GitLabProjectAccess = true
	projectLogin := login()
	if projectLogin.Code != http.StatusSeeOther || projectLogin.Header().Get("Location") != "/ui/project" {
		t.Fatal("GitLab project login did not open the project portal", projectLogin.Code)
	}
	projectCookie := projectLogin.Result().Cookies()[1]
	if w := request("GET", "/ui/api/session", "", projectCookie); w.Code != http.StatusOK {
		t.Fatal("project session rejected", w.Code)
	}
	if w := request("GET", "/ui/node", "", projectCookie); w.Code != http.StatusNotFound {
		t.Fatal("project session reached node inventory", w.Code)
	}
	u.Config.GitLabProjectAccess = false
	expired := login().Result().Cookies()[1]
	now = now.Add(uiTTL)
	if w := request("GET", "/ui/node", "", expired); w.Header().Get("Location") != "/ui/login" {
		t.Fatal("expired GitLab session still sees the inventory")
	}

	git.Close()
	for _, attempt := range []struct{ path, token string }{
		{"/ui/auth/local-viewer", "project-key"},
		{"/ui/auth/local", "viewer-key"},
	} {
		if w := request("POST", attempt.path, "token="+attempt.token, nil); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
			t.Fatalf("credential accepted for another role on %s: %d", attempt.path, w.Code)
		}
	}
	w = request("POST", "/ui/auth/local-viewer", "token=viewer-key", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/node" || len(w.Result().Cookies()) != 1 {
		t.Fatal("local viewer login failed with GitLab offline", w.Code)
	}
	localCookie := w.Result().Cookies()[0]
	if localCookie.Name != operatorCookie || !localCookie.Secure || !localCookie.HttpOnly ||
		localCookie.SameSite != http.SameSiteLaxMode || localCookie.Path != "/" || localCookie.Value == "viewer-key" {
		t.Fatal("invalid local viewer session cookie")
	}
	w = request("GET", "/ui/node", "", localCookie)
	for _, want := range []string{"Stopped guest", "Project guest", "Main VPC", "Private subnet"} {
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("local node overview missing %q", want)
		}
	}
	for _, forbidden := range []string{"host-uuid", "system domain", "wrong-role-uuid", "Wrong role guest", "private.xml", "fixture-viewer-secret", "viewer-key"} {
		if strings.Contains(w.Body.String(), forbidden) {
			t.Errorf("local node overview exposed %q", forbidden)
		}
	}
	csrfMatch = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(csrfMatch) != 2 {
		t.Fatal("local viewer logout token missing")
	}
	for _, path := range []string{"/ui/project", "/ui/api/project/vms", "/ui/api/serial/session", "/ui/api/summary"} {
		if w := request("GET", path, "", localCookie); w.Code != http.StatusNotFound {
			t.Errorf("local viewer reached %s: %d", path, w.Code)
		}
	}
	r = httptest.NewRequest("POST", "/ui/api/project/vms/vm-1/start", nil)
	r.AddCookie(localCookie)
	r.Header.Set("Origin", u.Config.PublicURL)
	r.Header.Set("X-CSRF-Token", csrfMatch[1])
	res = httptest.NewRecorder()
	s.Handler().ServeHTTP(res, r)
	if res.Code != http.StatusNotFound {
		t.Fatal("local viewer reached project power route")
	}
	if w = request("POST", "/ui/logout", "", localCookie); w.Code != http.StatusForbidden {
		t.Fatal("local viewer logout did not require CSRF", w.Code)
	}
	if w = request("POST", "/ui/logout", "csrf="+csrfMatch[1], localCookie); w.Code != http.StatusSeeOther {
		t.Fatal("local viewer logout failed", w.Code)
	}
	if w = request("GET", "/ui/node", "", localCookie); w.Header().Get("Location") != "/ui/login" {
		t.Fatal("logout left the local viewer session active")
	}
	w = request("POST", "/ui/auth/local", "token=project-key", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/project" {
		t.Fatal("local login failed with GitLab offline", w.Code)
	}
	if w := request("GET", "/ui/node", "", w.Result().Cookies()[0]); w.Code != http.StatusNotFound {
		t.Fatal("local login reached node inventory")
	}
}
