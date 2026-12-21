package observability

import (
	"fmt"
	"strings"
	"time"
)

// Bounded windows accepted by PromAdapter / HTTP client (fail-closed otherwise).
var defaultAllowedWindows = map[string]struct{}{
	"5m": {}, "1h": {}, "24h": {}, "7d": {}, "30d": {},
}

// ValidateMeasureQuery checks window/scope before any Prom call.
// Unknown scope or unsupported window must not fall through to a silent global query.
func ValidateMeasureQuery(q Query, allowedWindows map[string]struct{}, allowGlobal bool, allowedScopes map[string]struct{}) error {
	if allowedWindows == nil {
		allowedWindows = defaultAllowedWindows
	}
	w := strings.TrimSpace(q.Window)
	if w == "" {
		return fmt.Errorf("window required")
	}
	if _, ok := allowedWindows[w]; !ok {
		return fmt.Errorf("unsupported window %q", w)
	}
	st := strings.TrimSpace(q.ScopeType)
	sid := strings.TrimSpace(q.ScopeID)
	if st == "" && sid == "" {
		if !allowGlobal {
			return fmt.Errorf("scope required (global queries disabled)")
		}
		return nil
	}
	if st == "" || sid == "" {
		return fmt.Errorf("scope_type and scope_id must both be set")
	}
	key := st + ":" + sid
	if allowedScopes == nil {
		return fmt.Errorf("unknown scope %q (no scopes configured)", key)
	}
	if _, ok := allowedScopes[key]; !ok {
		return fmt.Errorf("unknown scope %q", key)
	}
	return nil
}

// ParseAt parses optional RFC3339 At; empty ⇒ zero time (querier may use server now).
func ParseAt(at string) (time.Time, error) {
	at = strings.TrimSpace(at)
	if at == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid at (want RFC3339)")
	}
	return t, nil
}
