package httpserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/buildinfo"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/metrics"
)

const maxBody = 1 << 20 // 1 MiB

// Server is the G5 stdlib HTTP API (+ minimal UI shell later).
type Server struct {
	Project        *ProjectProfile
	API            *APIService
	Auth           AuthConfig
	Operator       *OperatorUI
	ConsoleBackend ConsoleBackend
	serial         serialConsole
	// OperatorInterfaces observes the local domain for the selected staff VM.
	OperatorInterfaces func(vm domain.VmRecord) ([]VMInterface, error)
	// OperatorDomains observes all local libvirt domains for the node overview.
	OperatorDomains func(context.Context) ([]host.LookupResult, error)
	// Metrics is optional O01a /metrics registry (journal + RO host observe).
	Metrics *metrics.Registry

	// LabDropCreateReplyOnce: when set, the first successful POST /v1/vms
	// drops the HTTP response after the server effect (no body). Idempotent
	// retry with the same client_token must recover. Lab harness only.
	LabDropCreateReplyOnce string

	// Now overrides time for UI session TTL tests. Nil → time.Now.
	Now func() time.Time

	dropMu   sync.Mutex
	dropDone bool
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) authorized(r *http.Request) bool {
	return s.Auth.AuthorizedAt(r, s.now())
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.serve)
	return mux
}

func (s *Server) ProjectAPIHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Project == nil || !strings.HasPrefix(r.URL.Path, "/v1/") {
			http.NotFound(w, r)
			return
		}
		s.serveProject(w, r)
	})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if s.Project != nil {
		if s.Operator != nil && s.Operator.Config.ProjectOnly &&
			(r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/")) {
			s.serveOperator(w, r)
			return
		}
		s.serveProject(w, r)
		return
	}
	path := r.URL.Path
	if path == "/metrics" && s.Metrics != nil {
		if s.Auth.Required && !s.Auth.AuthorizedMetrics(r) {
			writeJSON(w, 401, map[string]any{"error": map[string]any{
				"code": "unauthorized", "message": "Authorization Bearer required",
			}})
			return
		}
		s.Metrics.Handler().ServeHTTP(w, r)
		return
	}
	if path == "/healthz" {
		if s.Auth.Required && !HealthzOpenWithoutAuth(s.Auth) && !s.authorized(r) {
			writeJSON(w, 401, map[string]any{"error": map[string]any{
				"code": "unauthorized", "message": "Authorization Bearer required",
			}})
			return
		}
		code, payload := s.API.Handle(http.MethodGet, path, nil)
		writeJSON(w, code, payload)
		return
	}
	if strings.HasPrefix(path, "/ui") {
		if s.Operator != nil {
			s.serveOperator(w, r)
		} else {
			s.serveUI(w, r, path)
		}
		return
	}
	if s.Auth.Required && !s.authorized(r) {
		if s.Metrics != nil {
			s.Metrics.HTTP.Observe(401)
		}
		writeJSON(w, 401, map[string]any{"error": map[string]any{
			"code": "unauthorized", "message": "Authorization Bearer required",
		}})
		return
	}
	if path == "/v1/version" && r.Method == http.MethodGet {
		if !s.Auth.Required {
			writeJSON(w, 401, errProject("unauthorized", "authentication required"))
			return
		}
		writeJSON(w, 200, buildinfo.Current())
		return
	}
	if path == "/v1/ui/summary" && r.Method == http.MethodGet && s.Operator != nil {
		code, payload := s.operatorSummary(r.Context(), false)
		writeJSON(w, code, payload)
		return
	}
	body, err := readJSONBody(r)
	if err != nil {
		if s.Metrics != nil {
			s.Metrics.HTTP.Observe(400)
		}
		msg := "invalid json body"
		if errors.Is(err, errBodyLimit) {
			msg = "body too large"
		}
		writeJSON(w, 400, map[string]any{"error": map[string]any{
			"code": "usage", "message": msg,
		}})
		return
	}
	handlePath := path
	if r.URL.RawQuery != "" {
		handlePath = path + "?" + r.URL.RawQuery
	}
	ctx := r.Context()
	longBackup := configuredCopyRequest(r.Method, path) || coldBackupRequest(r.Method, path) || coldRestoreRequest(r.Method, path) || coldRecoveryRequest(r.Method, path) || (r.Method == http.MethodPost && strings.HasPrefix(path, "/v1/operations/") && (strings.HasSuffix(path, "/backup-policy-run") || strings.HasSuffix(path, "/backup-policy-recover")))
	if longBackup {
		var cancel context.CancelFunc
		ctx, cancel, err = backupRequestContext(w, r)
		if err != nil {
			writeJSON(w, 503, map[string]any{"error": map[string]any{"code": "unavailable", "message": "cold operation response deadline unavailable"}})
			return
		}
		defer cancel()
	}
	code, payload := s.API.HandleContext(ctx, r.Method, handlePath, body)
	if longBackup {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(backupResponseBudget))
	}
	if s.Metrics != nil {
		s.Metrics.HTTP.Observe(code)
		if r.Method == http.MethodPost && path == "/v1/reconcile" {
			if code >= 200 && code < 300 {
				s.Metrics.Reconcile.ObserveOK()
			} else if code >= 500 {
				s.Metrics.Reconcile.ObserveErr()
			}
		}
	}
	if s.shouldDropCreateReply(r.Method, path, code) {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		// No hijack: leave connection without a JSON body (client sees truncated/empty).
		return
	}
	writeJSON(w, code, payload)
}

func (s *Server) shouldDropCreateReply(method, path string, code int) bool {
	if s.LabDropCreateReplyOnce == "" || method != http.MethodPost || path != "/v1/vms" {
		return false
	}
	if code < 200 || code >= 300 {
		return false
	}
	s.dropMu.Lock()
	defer s.dropMu.Unlock()
	if s.dropDone {
		return false
	}
	s.dropDone = true
	_ = os.WriteFile(s.LabDropCreateReplyOnce, []byte("dropped_after_effect\n"), 0o600)
	return true
}

func (s *Server) serveUI(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/ui/login" && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, loginHTML)
		return
	}
	if path == "/ui/session" && r.Method == http.MethodPost {
		s.handleUISession(w, r)
		return
	}
	if s.Auth.Required && !s.authorized(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(401)
		_, _ = io.WriteString(w, loginHTML)
		return
	}
	s.serveUIPages(w, r, path)
}

func (s *Server) handleUISession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !s.Auth.Required {
		w.WriteHeader(400)
		_, _ = io.WriteString(w, "<p>auth not required</p>")
		return
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(400)
		_, _ = io.WriteString(w, loginHTML+"<p>invalid form</p>")
		return
	}
	provided := r.Form.Get("token")
	if subtle.ConstantTimeCompare([]byte(provided), []byte(s.Auth.Token)) != 1 {
		w.WriteHeader(401)
		_, _ = io.WriteString(w, loginHTML+"<p>invalid token</p>")
		return
	}
	val, maxAge := mintUISessionCookie(s.Auth.Token, s.now())
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAge,
		// Secure: non-loopback bind, or KVM_PLATFORM_COOKIE_SECURE opt-in.
		// Never from X-Forwarded-Proto (client-forgeable). See A03 residual.
		Secure: s.Auth.SessionCookieSecure(),
	})
	w.Header().Set("Location", "/ui")
	w.WriteHeader(303)
}

func readJSONBody(r *http.Request) (map[string]any, error) {
	if r.Body == nil || r.ContentLength == 0 {
		return map[string]any{}, nil
	}
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, maxBody+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBody {
		return nil, errBodyLimit
	}
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	return body, nil
}

var errBodyLimit = errString("body too large")

type errString string

func (e errString) Error() string { return string(e) }

func writeJSON(w http.ResponseWriter, code int, payload map[string]any) {
	data, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

const loginHTML = `<!doctype html><html><body>
<h1>CLAVIRT login</h1>
<form method="post" action="/ui/session">
<label>token <input name="token" type="password" required/></label>
<button type="submit">Set session cookie</button>
</form>
<p>Loopback session only. No break-glass.</p>
</body></html>`
