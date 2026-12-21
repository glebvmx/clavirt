package httpserver

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

const cookieName = "kvm_platform_token"

var loopbackHosts = map[string]struct{}{
	"127.0.0.1": {},
	"::1":       {},
	"localhost": {},
}

// AuthConfig mirrors platform/kvm_platform/auth.py loopback-first bearer rules.
type AuthConfig struct {
	Required bool
	Token    string
	// MetricsToken is an optional scrape-only bearer. It authorizes GET /metrics
	// only (AuthorizedMetrics) and must never authorize API/UI paths.
	MetricsToken string
	BindHost     string
	// CookieSecure forces the UI session Set-Cookie Secure flag. Operator opt-in
	// for TLS reverse-proxy → loopback backend. Never inferred from
	// X-Forwarded-Proto or other client-controlled headers.
	CookieSecure bool
}

func (c AuthConfig) IsLoopback() bool {
	_, ok := loopbackHosts[c.BindHost]
	return ok
}

// SessionCookieSecure is Secure for UI session cookies: non-loopback bind, or
// explicit CookieSecure. Does not consult request headers.
func (c AuthConfig) SessionCookieSecure() bool {
	return c.CookieSecure || !c.IsLoopback()
}

// ResolveAuth reads KVM_PLATFORM_AUTH / KVM_PLATFORM_API_TOKEN_FILE like Python.
// Optional KVM_PLATFORM_COOKIE_SECURE=1|true|yes|on forces Secure cookies.
func ResolveAuth(bindHost, authMode, tokenFile string, environ map[string]string) (AuthConfig, error) {
	if environ == nil {
		environ = envMap()
	}
	if authMode == "" {
		authMode = environ["KVM_PLATFORM_AUTH"]
	}
	if tokenFile == "" {
		tokenFile = environ["KVM_PLATFORM_API_TOKEN_FILE"]
	}
	mode := strings.ToLower(strings.TrimSpace(authMode))
	switch mode {
	case "", "auto":
		if tokenFile != "" {
			mode = "on"
		} else {
			mode = "off"
		}
	case "off", "0", "false", "no":
		mode = "off"
	case "on", "1", "true", "yes", "required":
		mode = "on"
	default:
		return AuthConfig{}, fmt.Errorf("invalid auth mode %q; use on|off", authMode)
	}
	cfg := AuthConfig{
		BindHost:     bindHost,
		CookieSecure: envTruthy(environ["KVM_PLATFORM_COOKIE_SECURE"]),
	}
	if mode == "off" {
		if _, ok := loopbackHosts[bindHost]; !ok {
			return AuthConfig{}, fmt.Errorf("AUTH=off only allowed on loopback bind, got %q", bindHost)
		}
		cfg.Required = false
		return cfg, nil
	}
	if tokenFile == "" {
		return AuthConfig{}, fmt.Errorf("auth required but KVM_PLATFORM_API_TOKEN_FILE unset")
	}
	// Same FD: O_NOFOLLOW + fstat regular/owner-only/euid, then read (no Stat→ReadFile race).
	raw, err := fssecure.ReadOwnerOnlyFile(tokenFile)
	if err != nil {
		return AuthConfig{}, err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return AuthConfig{}, fmt.Errorf("token file must contain a single-line non-empty token")
	}
	cfg.Required = true
	cfg.Token = token
	if mf := strings.TrimSpace(environ["KVM_PLATFORM_METRICS_TOKEN_FILE"]); mf != "" {
		if err := cfg.AttachMetricsTokenFile(mf); err != nil {
			return AuthConfig{}, err
		}
	}
	return cfg, nil
}

// AttachMetricsTokenFile loads an owner-only scrape bearer into MetricsToken.
// Empty path is a no-op. Value must differ from the API token when both are set.
func (c *AuthConfig) AttachMetricsTokenFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	raw, err := fssecure.ReadOwnerOnlyFile(path)
	if err != nil {
		return fmt.Errorf("metrics token file: %w", err)
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" || strings.ContainsAny(tok, "\r\n") {
		return fmt.Errorf("metrics token file must contain a single-line non-empty token")
	}
	if c.Token != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(c.Token)) == 1 {
		return fmt.Errorf("metrics token must differ from API token")
	}
	c.MetricsToken = tok
	return nil
}

func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func envMap() map[string]string {
	out := map[string]string{}
	for _, e := range os.Environ() {
		if i := strings.IndexByte(e, '='); i > 0 {
			out[e[:i]] = e[i+1:]
		}
	}
	return out
}

func (c AuthConfig) Authorized(r *http.Request) bool {
	return c.AuthorizedAt(r, time.Now())
}

// bearerEquals reports whether Authorization is Bearer matching want (constant-time).
func bearerEquals(r *http.Request, want string) bool {
	if want == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return false
	}
	got := strings.TrimSpace(auth[7:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// AuthorizedAt is Authorized with an explicit clock (UI session absolute TTL).
// MetricsToken is never accepted here — scrape-only.
func (c AuthConfig) AuthorizedAt(r *http.Request, now time.Time) bool {
	if !c.Required {
		return true
	}
	if bearerEquals(r, c.Token) {
		return true
	}
	if cookie := r.Header.Get("Cookie"); cookie != "" {
		for _, part := range strings.Split(cookie, ";") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, cookieName+"=") {
				got := strings.TrimPrefix(part, cookieName+"=")
				if validUISessionCookie(c.Token, got, now) {
					return true
				}
			}
		}
	}
	return false
}

// AuthorizedMetrics authorizes GET /metrics: MetricsToken (if set) or API Token /
// UI session. MetricsToken alone must not unlock API routes (see AuthorizedAt).
func (c AuthConfig) AuthorizedMetrics(r *http.Request) bool {
	if !c.Required {
		return true
	}
	if bearerEquals(r, c.MetricsToken) {
		return true
	}
	return c.AuthorizedAt(r, time.Now())
}

func HealthzOpenWithoutAuth(c AuthConfig) bool {
	return !c.Required || c.IsLoopback()
}
