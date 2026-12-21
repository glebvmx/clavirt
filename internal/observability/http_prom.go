package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPromTimeout    = 3 * time.Second
	defaultPromMaxBody    = 1 << 20 // 1 MiB
	defaultPromStaleAfter = 5 * time.Minute
)

// CountTemplates are configured PromQL templates for one allowlisted query_id.
// Placeholders: {{window}}, {{scope_type}}, {{scope_id}} — only substituted after validation.
// Free-form PromQL from HTTP clients is never accepted.
type CountTemplates struct {
	Good  string
	Total string
	Unit  EligibleUnit
}

// HTTPPromConfig configures a bounded Prometheus HTTP InstantQuerier.
// BaseURL and BearerToken must never be logged.
type HTTPPromConfig struct {
	BaseURL     string // e.g. http://127.0.0.1:9090 — configured, not from request
	BearerToken string
	Timeout     time.Duration
	MaxBody     int64
	StaleAfter  time.Duration
	Templates   map[string]CountTemplates // query_id → templates
	HTTPClient  *http.Client              // optional; tests inject
}

// HTTPPromClient implements InstantQuerier against Prometheus /api/v1/query.
type HTTPPromClient struct {
	cfg HTTPPromConfig
	hc  *http.Client
}

// NewHTTPPromClient validates config shape (no network). Empty BaseURL ⇒ unusable (no_data).
func NewHTTPPromClient(cfg HTTPPromConfig) (*HTTPPromClient, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultPromTimeout
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = defaultPromMaxBody
	}
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = defaultPromStaleAfter
	}
	if cfg.Templates == nil {
		cfg.Templates = map[string]CountTemplates{}
	}
	for id, t := range cfg.Templates {
		if strings.TrimSpace(t.Good) == "" || strings.TrimSpace(t.Total) == "" {
			return nil, fmt.Errorf("query %q: good and total templates required", id)
		}
		if t.Unit != UnitRequests && t.Unit != UnitSeconds {
			return nil, fmt.Errorf("query %q: unit must be requests|seconds", id)
		}
		if err := validateTemplatePlaceholders(t.Good); err != nil {
			return nil, fmt.Errorf("query %q good: %w", id, err)
		}
		if err := validateTemplatePlaceholders(t.Total); err != nil {
			return nil, fmt.Errorf("query %q total: %w", id, err)
		}
	}
	if strings.TrimSpace(cfg.BaseURL) != "" {
		u, err := url.Parse(cfg.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("prom endpoint must be an HTTP(S) base URL without credentials/query/fragment")
		}
	}
	templates := make(map[string]CountTemplates, len(cfg.Templates))
	for k, v := range cfg.Templates {
		templates[k] = v
	}
	cfg.Templates = templates
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: cfg.Timeout}
	}
	copyClient := *hc
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPPromClient{cfg: cfg, hc: &copyClient}, nil
}

func validateTemplatePlaceholders(tmpl string) error {
	// Reject obvious injection of unvalidated client PromQL fragments.
	if strings.Contains(tmpl, "{{") {
		for _, ph := range []string{"{{window}}", "{{scope_type}}", "{{scope_id}}"} {
			tmpl = strings.ReplaceAll(tmpl, ph, "")
		}
		if strings.Contains(tmpl, "{{") || strings.Contains(tmpl, "}}") {
			return fmt.Errorf("only {{window}}, {{scope_type}}, {{scope_id}} placeholders allowed")
		}
	}
	return nil
}

func renderTemplate(tmpl, window, scopeType, scopeID string) string {
	out := tmpl
	out = strings.ReplaceAll(out, "{{window}}", window)
	out = strings.ReplaceAll(out, "{{scope_type}}", scopeType)
	out = strings.ReplaceAll(out, "{{scope_id}}", scopeID)
	return out
}

func (c *HTTPPromClient) QueryInstant(ctx context.Context, q InstantQuery) (InstantResult, error) {
	if c == nil || strings.TrimSpace(c.cfg.BaseURL) == "" {
		return InstantResult{Completeness: NoData}, nil
	}
	pair, ok := c.cfg.Templates[q.QueryID]
	if !ok {
		return InstantResult{Completeness: NoData}, nil
	}
	// One evaluation instant and one shared timeout cover both count queries.
	ref := q.At.UTC()
	if ref.IsZero() {
		ref = time.Now().UTC().Truncate(time.Millisecond)
	}
	if ref.After(time.Now().UTC().Add(time.Millisecond)) {
		return InstantResult{Completeness: Unknown}, nil
	}
	bounded, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	good, gts, gpartial, gerr := c.instantScalar(bounded, renderTemplate(pair.Good, q.Window, q.ScopeType, q.ScopeID), ref)
	if bounded.Err() != nil {
		return InstantResult{}, bounded.Err()
	}
	if gerr != nil && !errors.Is(gerr, errPromNoData) {
		return InstantResult{Completeness: Unknown}, nil
	}
	total, tts, tpartial, terr := c.instantScalar(bounded, renderTemplate(pair.Total, q.Window, q.ScopeType, q.ScopeID), ref)
	if bounded.Err() != nil {
		return InstantResult{}, bounded.Err()
	}
	if errors.Is(gerr, errPromNoData) && errors.Is(terr, errPromNoData) {
		return InstantResult{Unit: pair.Unit, EvaluatedAt: ref, StaleAfter: c.cfg.StaleAfter, Completeness: NoData}, nil
	}
	if gerr != nil || terr != nil {
		return InstantResult{Completeness: Unknown}, nil
	}
	out := InstantResult{Good: good, Total: total, Unit: pair.Unit, ObservedAt: gts, EvaluatedAt: ref, StaleAfter: c.cfg.StaleAfter, FreshnessBasis: "oldest_query_sample", Completeness: Complete}
	if tts.Before(out.ObservedAt) {
		out.ObservedAt = tts
	}
	// Tolerance is only numeric conversion precision of Prometheus timestamps.
	if gts.After(ref.Add(time.Millisecond)) || tts.After(ref.Add(time.Millisecond)) {
		out.Completeness = Unknown
		return out, nil
	}
	if ref.Sub(out.ObservedAt) > c.cfg.StaleAfter {
		out.Completeness = Stale
	} else if gpartial || tpartial {
		out.Completeness = Partial
	}
	return out, nil
}

var errPromNoData = errors.New("empty Prometheus result")

type promAPIResponse struct {
	Status   string   `json:"status"`
	Warnings []string `json:"warnings"`
	Infos    []string `json:"infos"`
	Data     struct {
		ResultType string          `json:"resultType"`
		Result     json.RawMessage `json:"result"`
	} `json:"data"`
}

func (c *HTTPPromClient) instantScalar(ctx context.Context, promQL string, at time.Time) (float64, time.Time, bool, error) {
	base := strings.TrimRight(c.cfg.BaseURL, "/")
	u, err := url.Parse(base + "/api/v1/query")
	if err != nil {
		return 0, time.Time{}, false, err
	}
	qv := url.Values{}
	qv.Set("query", promQL)
	if !at.IsZero() {
		qv.Set("time", strconv.FormatFloat(float64(at.UnixNano())/1e9, 'f', -1, 64))
	}
	u.RawQuery = qv.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, time.Time{}, false, err
	}
	if c.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.BearerToken)
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, time.Time{}, false, err
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, c.cfg.MaxBody+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return 0, time.Time{}, false, err
	}
	if int64(len(raw)) > c.cfg.MaxBody {
		return 0, time.Time{}, false, fmt.Errorf("response body too large")
	}
	if resp.StatusCode != http.StatusOK {
		return 0, time.Time{}, false, fmt.Errorf("prom status %d", resp.StatusCode)
	}
	var parsed promAPIResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0, time.Time{}, false, fmt.Errorf("prom json")
	}
	if parsed.Status != "success" {
		return 0, time.Time{}, false, fmt.Errorf("prom status=%s", parsed.Status)
	}
	resultJSON := bytes.TrimSpace(parsed.Data.Result)
	if len(resultJSON) == 0 || resultJSON[0] != '[' {
		return 0, time.Time{}, false, fmt.Errorf("invalid result shape")
	}
	var value []json.RawMessage
	switch parsed.Data.ResultType {
	case "vector":
		var samples []struct {
			Value []json.RawMessage `json:"value"`
		}
		if json.Unmarshal(parsed.Data.Result, &samples) != nil {
			return 0, time.Time{}, false, fmt.Errorf("invalid vector")
		}
		if len(samples) == 0 {
			return 0, time.Time{}, false, errPromNoData
		}
		if len(samples) != 1 {
			return 0, time.Time{}, false, fmt.Errorf("ambiguous count vector")
		}
		value = samples[0].Value
	case "scalar":
		if json.Unmarshal(parsed.Data.Result, &value) != nil {
			return 0, time.Time{}, false, fmt.Errorf("invalid scalar")
		}
	default:
		return 0, time.Time{}, false, fmt.Errorf("unsupported result type")
	}
	if len(value) != 2 {
		return 0, time.Time{}, false, fmt.Errorf("invalid sample tuple")
	}
	var ts float64
	var sample string
	if json.Unmarshal(value[0], &ts) != nil || !isFinite(ts) || ts <= 0 || ts > float64(math.MaxInt64)/1e9 || json.Unmarshal(value[1], &sample) != nil {
		return 0, time.Time{}, false, fmt.Errorf("invalid timestamp/sample")
	}
	number, err := strconv.ParseFloat(sample, 64)
	if err != nil || !isFinite(number) {
		return 0, time.Time{}, false, fmt.Errorf("non-finite sample")
	}
	seconds, fraction := math.Modf(ts)
	return number, time.Unix(int64(seconds), int64(fraction*1e9)).UTC(), len(parsed.Warnings) > 0 || len(parsed.Infos) > 0, nil
}
