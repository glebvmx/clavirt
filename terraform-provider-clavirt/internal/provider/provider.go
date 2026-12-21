package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/apiclient"
	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// Provider uses the existing staff API. Backend journal/OCC owns all effects.
func Provider() *schema.Provider {
	return &schema.Provider{
		Schema: map[string]*schema.Schema{
			"retire_vm_ids":           {Type: schema.TypeSet, Optional: true, Description: "Exact project VM IDs approved for retirement while retaining protected DATA. Used only on destroy.", Elem: &schema.Schema{Type: schema.TypeString, ValidateFunc: validation.StringMatch(regexp.MustCompile(`^vm-[0-9]{1,24}$`), "expected a stable project VM ID")}},
			"endpoint":                {Type: schema.TypeString, Required: true, Description: "Existing HTTPS API, or loopback HTTP; no URL credentials/query/fragment."},
			"token_file":              {Type: schema.TypeString, Optional: true, DefaultFunc: schema.EnvDefaultFunc("CLAVIRT_API_TOKEN_FILE", nil), Description: "Owner-only bearer file; never token contents in configuration/state. Legacy KVM_PLATFORM_API_TOKEN_FILE is supported."},
			"ca_file":                 {Type: schema.TypeString, Optional: true, DefaultFunc: schema.EnvDefaultFunc("CLAVIRT_API_CA_FILE", nil), Description: "Optional owner-only PEM trust bundle; TLS hostname/chain verification remains required."},
			"request_timeout_seconds": {Type: schema.TypeInt, Optional: true, Default: 15, ValidateFunc: validation.IntBetween(1, 60)},
		},
		ResourcesMap: map[string]*schema.Resource{
			"clavirt_project_ssh_access": sshResource(),
			"clavirt_vm":                 vmResource(), "clavirt_vpc": networkResource(false), "clavirt_subnet": networkResource(true),
			"clavirt_nat_gateway": egressResource(true), "clavirt_security_group": egressResource(false),
			"clavirt_alb": albResource(), "clavirt_postgresql_cluster": postgreSQLResource(),
			"clavirt_managed_postgresql":          managedPostgreSQLResource(),
			"clavirt_managed_postgresql_user":     managedPostgreSQLChildResource("user"),
			"clavirt_managed_postgresql_database": managedPostgreSQLChildResource("database"),
		},
		DataSourcesMap:       map[string]*schema.Resource{"clavirt_vm": vmDataSource()},
		ConfigureContextFunc: configure,
	}
}
func configure(ctx context.Context, d *schema.ResourceData) (any, diag.Diagnostics) {
	endpoint := strings.TrimRight(d.Get("endpoint").(string), "/")
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, diag.Errorf("invalid API endpoint; use HTTPS or loopback HTTP without credentials/query/fragment")
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, diag.Errorf("HTTP is allowed only for loopback API endpoints")
		}
	}
	file := d.Get("token_file").(string)
	if file == "" {
		file = os.Getenv("KVM_PLATFORM_API_TOKEN_FILE")
	}
	if file == "" {
		return nil, diag.Errorf("an owner-only API token_file is required")
	}
	token, err := apiclient.LoadToken(file)
	if err != nil || token == "" || strings.ContainsAny(token, "\r\n") {
		return nil, diag.Errorf("API credential file is unavailable, unsafe or not one nonempty line")
	}
	hc := &http.Client{Timeout: time.Duration(d.Get("request_timeout_seconds").(int)) * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if path := d.Get("ca_file").(string); path != "" {
		raw, err := fssecure.ReadOwnerOnlyFile(path)
		if err != nil {
			return nil, diag.Errorf("API CA file unavailable or unsafe")
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(raw) {
			return nil, diag.Errorf("API CA file contains no certificates")
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
		hc.Transport = transport
	}
	retireVMIDs := map[string]bool{}
	for _, id := range d.Get("retire_vm_ids").(*schema.Set).List() {
		retireVMIDs[id.(string)] = true
	}
	return &api{client: &apiclient.Client{BaseURL: endpoint, Token: token, HTTPClient: hc, MaxResponseBytes: 4 << 20}, retireVMIDs: retireVMIDs}, nil
}
func failure(err error) diag.Diagnostics { return diag.Errorf("%s", err.Error()) }
func safeHTTP(status int) error {
	return fmt.Errorf("API request unavailable or refused (HTTP %d); state/intent retained, no automatic recovery", status)
}
