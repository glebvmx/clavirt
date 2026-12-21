package httpserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

const operatorCookie = "__Host-clavirt_ui"
const loginCookie = "__Host-clavirt_login"
const uiTTL = 12 * time.Hour

type OperatorConfig struct {
	Project             *UIProjectConfig  `json:"project,omitempty"`
	NodeProjects        []UIProjectConfig `json:"node_projects,omitempty"`
	GitLabProjectAccess bool              `json:"gitlab_project_access,omitempty"`
	ProjectOnly         bool              `json:"project_only,omitempty"`
	PublicURL           string            `json:"public_url"`
	GitLabURL           string            `json:"gitlab_url"`
	ClientID            string            `json:"client_id"`
	ClientSecretFile    string            `json:"client_secret_file"`
	AllowedUserID       int64             `json:"allowed_user_id"`
	ViewerTokenFile     string            `json:"node_viewer_token_file,omitempty"`
	LocalTokenFile      string            `json:"local_token_file,omitempty"`
	DemoVMID           string            `json:"demo_vm_id"`
	PrometheusURL       string            `json:"prometheus_url"`
}
type uiLogin struct {
	verifier string
	expires  time.Time
}
type uiSession struct {
	csrf       string
	userID     int64
	username   string
	nodeViewer bool
	expires    time.Time
}
type OperatorUI struct {
	Config       OperatorConfig
	secret       string
	localKey     [32]byte
	viewerKey    [32]byte
	client       *http.Client
	oauthClient  *http.Client
	mu           sync.Mutex
	logins       map[string]uiLogin
	sessions     map[string]uiSession
	project      *uiProjectAdapter
	nodeProjects []*uiProjectAdapter
}

// Configuration is opt-in; old CLI/API and loopback UI remain unchanged when absent.
// All credentials are host-local owner-only files, never flags, HTML or log values.
func LoadOperatorUIFromEnv() (*OperatorUI, error) {
	path := os.Getenv("CLAVIRT_UI_CONFIG")
	if path == "" {
		return nil, nil
	}
	raw, e := fssecure.ReadOwnerOnlyFile(path)
	if e != nil {
		return nil, fmt.Errorf("operator UI config unreadable")
	}
	var c OperatorConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil {
		return nil, fmt.Errorf("invalid operator UI config")
	}
	if e := dec.Decode(new(any)); e != io.EOF {
		return nil, fmt.Errorf("invalid operator UI config suffix")
	}
	validSurface := validUIURL(c.PrometheusURL, false) && c.DemoVMID != ""
	if c.ProjectOnly {
		validSurface = c.Project != nil && c.DemoVMID == "" && c.PrometheusURL == ""
	}
	if !validUIURL(c.PublicURL, true) || !validSurface {
		return nil, fmt.Errorf("invalid operator UI origin/identity")
	}
	u := &OperatorUI{Config: c, logins: map[string]uiLogin{}, sessions: map[string]uiSession{}}
	nodeView := len(c.NodeProjects) != 0
	oauthConfigured := c.GitLabURL != "" || c.ClientID != "" || c.ClientSecretFile != "" || c.AllowedUserID != 0
	if c.GitLabProjectAccess && (!c.ProjectOnly || !oauthConfigured) {
		return nil, fmt.Errorf("GitLab project access requires a project-only portal and OAuth")
	}
	if c.ViewerTokenFile != "" && !nodeView {
		return nil, fmt.Errorf("local node viewer login requires a node inventory")
	}
	if nodeView && (!c.ProjectOnly || c.LocalTokenFile == "") {
		return nil, fmt.Errorf("node overview requires a project portal with local operator login")
	}
	if c.LocalTokenFile != "" {
		if !c.ProjectOnly || !nodeView && oauthConfigured {
			return nil, fmt.Errorf("invalid local operator login configuration")
		}
		key, err := fssecure.ReadOwnerOnlyFile(c.LocalTokenFile)
		key = bytes.TrimSpace(key)
		if err != nil || !projectDigest.Match(key) {
			return nil, fmt.Errorf("local operator login requires an owner-only file with a 32-byte hex token")
		}
		u.localKey = sha256.Sum256(key)
	}
	if c.ViewerTokenFile != "" {
		key, err := fssecure.ReadOwnerOnlyFile(c.ViewerTokenFile)
		key = bytes.TrimSpace(key)
		if err != nil || !projectDigest.Match(key) {
			return nil, fmt.Errorf("local node viewer login requires an owner-only file with a 32-byte hex token")
		}
		u.viewerKey = sha256.Sum256(key)
		if subtle.ConstantTimeCompare(u.viewerKey[:], u.localKey[:]) == 1 {
			return nil, fmt.Errorf("local node viewer and operator login require distinct keys")
		}
	}
	if oauthConfigured || c.LocalTokenFile == "" || (nodeView && c.ViewerTokenFile == "") {
		if !validUIURL(c.GitLabURL, true) || c.ClientID == "" || c.AllowedUserID < 1 {
			return nil, fmt.Errorf("invalid operator UI origin/identity")
		}
		secret, err := fssecure.ReadOwnerOnlyFile(c.ClientSecretFile)
		if err != nil || len(bytes.TrimSpace(secret)) == 0 {
			return nil, fmt.Errorf("operator UI secret unreadable")
		}
		u.secret = strings.TrimSpace(string(secret))
		u.client = &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	if c.Project != nil {
		u.project, e = loadUIProject(*c.Project)
		if e != nil {
			return nil, e
		}
	}
	if nodeView {
		u.nodeProjects, e = loadNodeProjects(c.NodeProjects, c.Project.ProjectID)
		if e != nil {
			return nil, e
		}
	}
	return u, nil
}

// LoadOperatorUIForListener binds the project portal to this daemon's own
// authenticated loopback endpoint and the operator declared in its journal profile.
func LoadOperatorUIForListener(project *ProjectProfile, bind string, localTLS bool) (*OperatorUI, error) {
	ui, err := LoadOperatorUIFromEnv()
	if err != nil || ui == nil {
		return ui, err
	}
	if project == nil && !ui.Config.ProjectOnly {
		return ui, nil
	}
	host, _, splitErr := net.SplitHostPort(bind)
	ip := net.ParseIP(host)
	if project != nil && ui.Config.ProjectOnly && ui.project != nil && localTLS &&
		splitErr == nil && ip.IsLoopback() {
		binding := ui.project.config
		if binding.Endpoint == "https://"+bind && binding.ProjectID == project.Policy.ID && binding.Authority == project.Policy.Authority() {
			for _, principal := range project.Principals {
				if principal.Actor == binding.Actor && principal.Role == binding.portalRole() && principal.TokenFile == binding.TokenFile &&
					binding.portalRole() == "viewer" {
					return ui, nil
				}
			}
		}
	}
	return nil, fmt.Errorf("project-only UI requires its exact loopback TLS authority and portal credential")
}
func validUIURL(raw string, https bool) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/") && ((https && u.Scheme == "https") || (!https && (u.Scheme == "http" || u.Scheme == "https"))) && !strings.HasSuffix(raw, "/")
}
func uiRandom() string {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("system random unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func uiCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func (u *OperatorUI) prune(now time.Time) {
	for k, v := range u.logins {
		if !now.Before(v.expires) {
			delete(u.logins, k)
		}
	}
	for k, v := range u.sessions {
		if !now.Before(v.expires) {
			delete(u.sessions, k)
		}
	}
}
func (u *OperatorUI) session(r *http.Request, now time.Time) (uiSession, bool) {
	c, e := r.Cookie(operatorCookie)
	if e != nil {
		return uiSession{}, false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	v, ok := u.sessions[c.Value]
	if ok && !now.Before(v.expires) {
		delete(u.sessions, c.Value)
		ok = false
	}
	return v, ok
}
func (u *OperatorUI) jsonRequest(ctx context.Context, method, endpoint, bearer string, form url.Values, out any) error {
	return jsonRequestWithClient(ctx, u.client, method, endpoint, bearer, form, out)
}

func (u *OperatorUI) jsonOAuthRequest(ctx context.Context, method, endpoint, bearer string, form url.Values, out any) error {
	client := u.client
	if u.oauthClient != nil {
		client = u.oauthClient
	}
	return jsonRequestWithClient(ctx, client, method, endpoint, bearer, form, out)
}

func jsonRequestWithClient(ctx context.Context, client *http.Client, method, endpoint, bearer string, form url.Values, out any) error {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint, body)
	if e != nil {
		return fmt.Errorf("upstream unavailable")
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, e := client.Do(req)
	if e != nil {
		return fmt.Errorf("upstream unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("upstream refused")
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024+1))
	if e != nil || len(raw) > 2*1024*1024 {
		return fmt.Errorf("upstream response unavailable")
	}
	if json.Unmarshal(raw, out) != nil {
		return fmt.Errorf("upstream response invalid")
	}
	return nil
}
func (s *Server) operatorAuth(w http.ResponseWriter, r *http.Request) bool {
	u := s.Operator
	local := u.Config.LocalTokenFile != ""
	localViewer := u.Config.ViewerTokenFile != ""
	oauth := u.client != nil
	switch r.URL.Path {
	case "/ui/login":
		if r.Method != "GET" {
			http.NotFound(w, r)
			return true
		}
		login := ""
		if oauth {
			login = gitLabLoginHTML
		}
		if local {
			// Browsers need a same-origin Origin header for the local form POST.
			w.Header().Set("Referrer-Policy", "same-origin")
			login += localLoginHTML
		}
		if localViewer {
			login += localViewerLoginHTML
		}
		writeHTML(w, 200, operatorLoginHTML+login+"</main></body></html>")
		return true
	case "/ui/auth/local", "/ui/auth/local-viewer":
		viewer := r.URL.Path == "/ui/auth/local-viewer"
		if (viewer && !localViewer) || (!viewer && !local) || r.Method != http.MethodPost || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return true
		}
		if r.Header.Get("Origin") != u.Config.PublicURL {
			http.Error(w, "Запрос не подтверждён", http.StatusForbidden)
			return true
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["token"]) != 1 {
			http.Error(w, "Некорректный запрос входа", http.StatusBadRequest)
			return true
		}
		key := sha256.Sum256([]byte(r.PostForm.Get("token")))
		credential := &u.localKey
		session := uiSession{username: u.Config.Project.Actor}
		if viewer {
			credential = &u.viewerKey
			session = uiSession{nodeViewer: true}
		}
		if subtle.ConstantTimeCompare(key[:], credential[:]) != 1 {
			http.Error(w, "Нет доступа к Clavirt", http.StatusUnauthorized)
			return true
		}
		s.startOperatorSession(w, r, session)
		return true
	case "/ui/auth/gitlab":
		if !oauth || r.Method != "GET" {
			http.NotFound(w, r)
			return true
		}
		state, verifier := uiRandom(), uiRandom()
		u.mu.Lock()
		u.prune(s.now())
		if len(u.logins) >= 512 {
			u.mu.Unlock()
			http.Error(w, "Слишком много попыток входа", 429)
			return true
		}
		u.logins[state] = uiLogin{verifier, s.now().Add(5 * time.Minute)}
		u.mu.Unlock()
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{"client_id": {u.Config.ClientID}, "redirect_uri": {u.Config.PublicURL + "/ui/auth/gitlab/callback"}, "response_type": {"code"}, "scope": {"read_user"}, "state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
		uiCookie(w, loginCookie, state, 300)
		http.Redirect(w, r, u.Config.GitLabURL+"/oauth/authorize?"+q.Encode(), 302)
		return true
	case "/ui/auth/gitlab/callback":
		if !oauth || r.Method != "GET" {
			http.NotFound(w, r)
			return true
		}
		state := r.URL.Query().Get("state")
		c, e := r.Cookie(loginCookie)
		if e != nil || len(state) != 43 || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
			http.Error(w, "Вход не подтверждён. Начните заново.", 400)
			return true
		}
		u.mu.Lock()
		login, ok := u.logins[state]
		delete(u.logins, state)
		u.mu.Unlock()
		uiCookie(w, loginCookie, "", -1)
		if !ok || !s.now().Before(login.expires) || len(r.URL.Query()["code"]) != 1 || r.URL.Query().Get("code") == "" || r.URL.Query().Get("error") != "" {
			http.Error(w, "Вход истёк или отклонён", 400)
			return true
		}
		var token struct {
			AccessToken string `json:"access_token"`
		}
		form := url.Values{"client_id": {u.Config.ClientID}, "client_secret": {u.secret}, "code": {r.URL.Query().Get("code")}, "grant_type": {"authorization_code"}, "redirect_uri": {u.Config.PublicURL + "/ui/auth/gitlab/callback"}, "code_verifier": {login.verifier}}
		if u.jsonOAuthRequest(r.Context(), "POST", u.Config.GitLabURL+"/oauth/token", "", form, &token) != nil || token.AccessToken == "" {
			http.Error(w, "GitLab недоступен или отказал во входе", 502)
			return true
		}
		var user struct {
			ID       int64  `json:"id"`
			Username string `json:"username"`
		}
		if u.jsonOAuthRequest(r.Context(), "GET", u.Config.GitLabURL+"/api/v4/user", token.AccessToken, nil, &user) != nil {
			http.Error(w, "Не удалось подтвердить пользователя", 502)
			return true
		}
		if user.ID != u.Config.AllowedUserID {
			http.Error(w, "Нет доступа к Clavirt", 403)
			return true
		}
		s.startOperatorSession(w, r, uiSession{userID: user.ID, username: user.Username, nodeViewer: len(u.nodeProjects) != 0 && !u.Config.GitLabProjectAccess})
		return true
	}
	return false
}

func (s *Server) startOperatorSession(w http.ResponseWriter, r *http.Request, session uiSession) {
	u := s.Operator
	now := s.now()
	session.csrf = uiRandom()
	session.expires = now.Add(uiTTL)
	key := uiRandom()
	u.mu.Lock()
	u.prune(now)
	if len(u.sessions) >= 1024 {
		u.mu.Unlock()
		http.Error(w, "Слишком много сессий", http.StatusTooManyRequests)
		return
	}
	u.sessions[key] = session
	u.mu.Unlock()
	uiCookie(w, operatorCookie, key, int(uiTTL.Seconds()))
	log.Printf("operator_ui event=login %s", session.auditIdentity())
	target := "/ui"
	if u.Config.ProjectOnly {
		target = "/ui/project"
	}
	if session.nodeViewer {
		target = "/ui/node"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s uiSession) auditIdentity() string {
	if s.userID == 0 {
		if s.nodeViewer {
			return "local_node_viewer=true"
		}
		return fmt.Sprintf("local_operator=%q", s.username)
	}
	return fmt.Sprintf("gitlab_user_id=%d", s.userID)
}
func (s *Server) serveOperator(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	if r.Method == "GET" && (r.URL.Path == "/ui/style.css" || r.URL.Path == "/ui/node/style.css") {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		fmt.Fprint(w, operatorCSS)
		if r.URL.Path == "/ui/node/style.css" {
			fmt.Fprint(w, tenantCSS)
		}
		return
	}
	if s.operatorAuth(w, r) {
		return
	}
	session, ok := s.Operator.session(r, s.now())
	allowed := session.userID == s.Operator.Config.AllowedUserID
	if len(s.Operator.nodeProjects) != 0 {
		allowed = (session.nodeViewer || s.Operator.Config.GitLabProjectAccess) && allowed
		if session.userID == 0 {
			allowed = s.Operator.Config.LocalTokenFile != ""
			if session.nodeViewer {
				allowed = s.Operator.Config.ViewerTokenFile != ""
			}
		}
	}
	if !ok || !allowed {
		if strings.HasPrefix(r.URL.Path, "/ui/api/") {
			writeJSON(w, 401, map[string]any{"error": "Требуется вход"})
		} else {
			http.Redirect(w, r, "/ui/login", 303)
		}
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		csrf := r.Header.Get("X-CSRF-Token")
		if session.nodeViewer && r.URL.Path == "/ui/logout" {
			r.Body = http.MaxBytesReader(w, r.Body, 1024)
			if r.ParseForm() == nil && len(r.PostForm["csrf"]) == 1 {
				csrf = r.PostForm.Get("csrf")
			}
		}
		if r.Header.Get("Origin") != s.Operator.Config.PublicURL || subtle.ConstantTimeCompare([]byte(csrf), []byte(session.csrf)) != 1 {
			http.Error(w, "Запрос не подтверждён", 403)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/ui/logout" {
			c, _ := r.Cookie(operatorCookie)
			s.Operator.mu.Lock()
			delete(s.Operator.sessions, c.Value)
			s.Operator.mu.Unlock()
			s.closeConsoleSession(c.Value)
			uiCookie(w, operatorCookie, "", -1)
			if session.nodeViewer {
				http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
				return
			}
			writeJSON(w, 200, map[string]any{"logged_out": true})
			return
		}
	}
	if session.nodeViewer {
		if r.Method == http.MethodGet && r.URL.Path == "/ui" {
			http.Redirect(w, r, "/ui/node", http.StatusSeeOther)
		} else if r.Method == http.MethodGet && r.URL.Path == "/ui/node" {
			s.serveNodeOverview(w, r, session)
		} else {
			http.NotFound(w, r)
		}
		return
	}
	if s.serveUISerial(w, r, session) || s.serveUIProject(w, r, session) {
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/ui/api/session" {
		writeJSON(w, 200, map[string]any{"csrf": session.csrf, "username": session.username, "project_enabled": s.Operator.project != nil, "serial_console": s.serialEnabled()})
		return
	}
	if s.Operator.Config.ProjectOnly {
		if r.Method == http.MethodGet && r.URL.Path == "/ui" {
			http.Redirect(w, r, "/ui/project", http.StatusSeeOther)
		} else {
			http.NotFound(w, r)
		}
		return
	}
	s.serveOperatorPages(w, r, session)
}

const operatorLoginHTML = `<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Clavirt — вход</title><link rel="stylesheet" href="/ui/style.css"><body><main class="login"><div class="brand">CLAVIRT</div><h1>Твои виртуальные машины</h1><p>Управление, операции и защита данных.</p>`
const gitLabLoginHTML = `<a class="button" href="/ui/auth/gitlab">Войти через GitLab</a>`
const localLoginHTML = `<form action="/ui/auth/local" method="post"><label>Ключ оператора <input type="password" name="token" autocomplete="current-password" maxlength="64" required></label><button class="button" type="submit">Войти</button></form>`
const localViewerLoginHTML = `<form action="/ui/auth/local-viewer" method="post"><label>Ключ просмотра узла <input type="password" name="token" autocomplete="current-password" maxlength="64" required></label><button class="button" type="submit">Открыть обзор</button></form>`
