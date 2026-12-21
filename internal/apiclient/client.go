// Package apiclient is the HTTP client used by clavirtctl (G1).
// No imports of server/store/libvirt — API contract only.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
	// MaxResponseBytes optionally bounds JSON/protocol bodies for clients such
	// as the Terraform provider. Zero retains the existing CLI behavior.
	MaxResponseBytes int64
}

// ProtocolError is a non-JSON (or otherwise undecodable) HTTP body.
// Callers must treat this as failure even when Status is 2xx.
type ProtocolError struct {
	Status int
	Body   string
}

func (e *ProtocolError) Error() string {
	return fmt.Sprintf("protocol: HTTP %d non-JSON body (%d bytes)", e.Status, len(e.Body))
}

func LoadToken(tokenFile string) (string, error) {
	path := tokenFile
	if path == "" {
		path = os.Getenv("KVM_PLATFORM_API_TOKEN_FILE")
	}
	if path == "" {
		return "", nil
	}
	b, err := fssecure.ReadOwnerOnlyFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	return tok, nil
}

func (c *Client) http() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 60 * time.Second}
}

// Call performs JSON HTTP.
// Transport failures and non-JSON bodies return err (protocol/transport).
// Non-2xx with JSON body returns status + payload + nil err (CLI maps status→exit).
func (c *Client) Call(ctx context.Context, method, path string, body any) (status int, payload any, err error) {
	var rdr io.Reader
	if body != nil {
		raw, mErr := json.Marshal(body)
		if mErr != nil {
			return 0, nil, mErr
		}
		rdr = bytes.NewReader(raw)
	}
	url := strings.TrimRight(c.BaseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	var reader io.Reader = resp.Body
	if c.MaxResponseBytes > 0 {
		reader = io.LimitReader(resp.Body, c.MaxResponseBytes+1)
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if c.MaxResponseBytes > 0 && int64(len(raw)) > c.MaxResponseBytes {
		return resp.StatusCode, nil, &ProtocolError{Status: resp.StatusCode, Body: "response exceeds configured byte limit"}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		// Empty body is not valid JSON API payload for this contract.
		return resp.StatusCode, nil, &ProtocolError{Status: resp.StatusCode, Body: ""}
	}
	var parsed any
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return resp.StatusCode, nil, &ProtocolError{Status: resp.StatusCode, Body: string(raw)}
	}
	return resp.StatusCode, parsed, nil
}

// RedactTokenForLog never returns the live token; for tests/guards only.
func RedactTokenForLog(token string) string {
	if token == "" {
		return ""
	}
	return "***"
}

// ScrubToken replaces any occurrence of token in s (e.g. before printing errors).
// Empty token is a no-op. Does not invent redaction of unknown secrets.
func ScrubToken(s, token string) string {
	if token == "" || s == "" || !strings.Contains(s, token) {
		return s
	}
	return strings.ReplaceAll(s, token, "***")
}

// Authorization / cookie values that may appear in transport or dump strings
// without the caller knowing the exact secret.
var (
	reBearerAuth = regexp.MustCompile(`(?i)(Authorization:\s*Bearer\s+)(\S+)`)
	reBearerWord = regexp.MustCompile(`(?i)(\bBearer\s+)(\S+)`)
	reUICookie   = regexp.MustCompile(`(?i)(kvm_platform_token=)([^;\s]+)`)
)

// ScrubAuthMaterial redacts Bearer credentials and UI session cookie values
// from arbitrary text without needing the live token. Complements ScrubToken.
func ScrubAuthMaterial(s string) string {
	if s == "" {
		return s
	}
	s = reBearerAuth.ReplaceAllString(s, `${1}***`)
	s = reBearerWord.ReplaceAllString(s, `${1}***`)
	s = reUICookie.ReplaceAllString(s, `${1}***`)
	return s
}

// ScrubForDisplay applies known-token scrub then generic auth material scrub.
func ScrubForDisplay(s, token string) string {
	return ScrubAuthMaterial(ScrubToken(s, token))
}

func FormatJSON(payload any) (string, error) {
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func ExitCodeForHTTP(status int) int {
	if status >= 200 && status < 300 {
		return 0
	}
	return 1
}

func UsageErrorf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}
