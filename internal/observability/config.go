package observability

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

// FileConfig is the opt-in JSON for daemon observability.
// Absent / empty path ⇒ callers keep DefaultService (no_data, empty SLO/SLA).
// Secrets: use bearer_token_file only; never log BaseURL with credentials.
type FileConfig struct {
	Prom    *FilePromConfig    `json:"prom,omitempty"`
	Adapter *FileAdapterConfig `json:"adapter,omitempty"`
	Catalog *FileCatalog       `json:"catalog,omitempty"`
}

type FilePromConfig struct {
	BaseURL         string                    `json:"base_url"`
	BearerTokenFile string                    `json:"bearer_token_file,omitempty"`
	TimeoutMS       int                       `json:"timeout_ms,omitempty"`
	StaleAfterMS    int                       `json:"stale_after_ms,omitempty"`
	Templates       map[string]CountTemplates `json:"templates"`
}

type FileAdapterConfig struct {
	Allowlist      map[string]string `json:"allowlist"`
	AllowedWindows []string          `json:"allowed_windows"`
	AllowedScopes  []string          `json:"allowed_scopes"`
	AllowGlobal    bool              `json:"allow_global"`
}

type FileCatalog struct {
	SLIs []SliDefinition `json:"slis"`
	SLOs []SloDefinition `json:"slos"`
	SLAs []SlaDefinition `json:"slas"`
}

// LoadServiceFromFile builds a Service from an explicit opt-in config file.
// Returns (nil, nil) only if path is empty — caller should use DefaultService.
func LoadServiceFromFile(path string) (*Service, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("obs config: %w", err)
	}
	var fc FileConfig
	if err := json.Unmarshal(raw, &fc); err != nil {
		return nil, fmt.Errorf("obs config json: %w", err)
	}
	return ServiceFromFileConfig(fc)
}

// ServiceFromFileConfig validates and wires catalog + Prom adapter.
func ServiceFromFileConfig(fc FileConfig) (*Service, error) {
	cat := EmptyTargetCatalog()
	if fc.Catalog != nil {
		cat = Catalog{SLIs: fc.Catalog.SLIs, SLOs: fc.Catalog.SLOs, SLAs: fc.Catalog.SLAs}
		if len(cat.SLIs) == 0 {
			cat.SLIs = BuiltinSLIDefinitions()
		}
	}
	if err := ValidateCatalog(cat); err != nil {
		return nil, fmt.Errorf("obs catalog: %w", err)
	}

	var provider Provider = NoDataProvider{}
	if fc.Prom != nil && strings.TrimSpace(fc.Prom.BaseURL) != "" {
		if fc.Adapter == nil || len(fc.Adapter.Allowlist) == 0 {
			return nil, fmt.Errorf("obs config: prom.base_url set but adapter.allowlist empty")
		}
		if len(fc.Prom.Templates) == 0 {
			return nil, fmt.Errorf("obs config: prom.templates required when base_url set")
		}
		for sliID, queryID := range fc.Adapter.Allowlist {
			var shape *SliDefinition
			for i := range cat.SLIs {
				if cat.SLIs[i].SliID == sliID {
					shape = &cat.SLIs[i]
					break
				}
			}
			template, ok := fc.Prom.Templates[queryID]
			if shape == nil || !ok || template.Unit != expectedUnit(*shape) {
				return nil, fmt.Errorf("obs allowlist/catalog/count units differ")
			}
		}
		token := ""
		if f := strings.TrimSpace(fc.Prom.BearerTokenFile); f != "" {
			b, err := fssecure.ReadOwnerOnlyFile(f)
			if err != nil {
				return nil, fmt.Errorf("obs bearer_token_file: %w", err)
			}
			token = strings.TrimSpace(string(b))
			if token == "" || strings.ContainsAny(token, "\r\n") {
				return nil, fmt.Errorf("obs bearer token must be one nonempty line")
			}
		}
		timeout := time.Duration(fc.Prom.TimeoutMS) * time.Millisecond
		stale := time.Duration(fc.Prom.StaleAfterMS) * time.Millisecond
		client, err := NewHTTPPromClient(HTTPPromConfig{
			BaseURL:     strings.TrimSpace(fc.Prom.BaseURL),
			BearerToken: token,
			Timeout:     timeout,
			StaleAfter:  stale,
			Templates:   fc.Prom.Templates,
		})
		if err != nil {
			return nil, fmt.Errorf("obs prom client: %w", err)
		}
		windows := map[string]struct{}{}
		for _, w := range fc.Adapter.AllowedWindows {
			windows[w] = struct{}{}
		}
		if len(windows) == 0 {
			windows = defaultAllowedWindows
		}
		scopes := map[string]struct{}{}
		for _, s := range fc.Adapter.AllowedScopes {
			scopes[s] = struct{}{}
		}
		provider = NewPromAdapterCfg(client, PromAdapterConfig{
			Timeout:        timeout,
			Allowlist:      fc.Adapter.Allowlist,
			AllowedWindows: windows,
			AllowedScopes:  scopes,
			AllowGlobal:    fc.Adapter.AllowGlobal,
		})
	}

	return NewService(cat, provider)
}
