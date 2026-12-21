package httpserver

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// UI session absolute TTL. Browser Max-Age matches. Not an API Bearer lifetime
// and not a revoke/rotate primitive (those need a separate A03 packet).
const sessionTTL = 12 * time.Hour

// mintUISessionCookie returns cookie value v1.<expunix>.<hmac-hex> keyed by the
// API token. Does not embed the API token in the cookie.
func mintUISessionCookie(apiToken string, now time.Time) (value string, maxAgeSec int) {
	exp := now.UTC().Add(sessionTTL).Unix()
	mac := sessionMAC(apiToken, exp)
	return fmt.Sprintf("v1.%d.%s", exp, hex.EncodeToString(mac)), int(sessionTTL.Seconds())
}

func validUISessionCookie(apiToken, cookieVal string, now time.Time) bool {
	if apiToken == "" || cookieVal == "" {
		return false
	}
	// Legacy cookie == raw API token: refuse (no absolute TTL). Force re-login.
	if subtle.ConstantTimeCompare([]byte(cookieVal), []byte(apiToken)) == 1 {
		return false
	}
	parts := strings.Split(cookieVal, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || exp <= 0 {
		return false
	}
	// Reject at exp inclusive: cookie valid while now < exp only.
	if now.UTC().Unix() >= exp {
		return false
	}
	want, err := hex.DecodeString(parts[2])
	if err != nil || len(want) != sha256.Size {
		return false
	}
	got := sessionMAC(apiToken, exp)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func sessionMAC(apiToken string, exp int64) []byte {
	m := hmac.New(sha256.New, []byte(apiToken))
	_, _ = m.Write([]byte(strconv.FormatInt(exp, 10)))
	return m.Sum(nil)
}
