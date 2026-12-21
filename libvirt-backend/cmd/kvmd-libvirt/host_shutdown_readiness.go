//go:build linux && libvirt

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

// Readiness checks a fixed endpoint over TLS. Address pins the destination;
// ServerName pins the application and CAFile is an owner-controlled trust root.
type hostShutdownReadinessProbe struct {
	Kind       string `json:"kind"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	ServerName string `json:"server_name"`
	CAFile     string `json:"ca_file"`
}

var hostShutdownDNSName = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (p hostShutdownReadinessProbe) validate() error {
	ip, err := netip.ParseAddr(p.Address)
	if err != nil || !ip.Is4() || !(ip.IsPrivate() || ip.IsLoopback()) || p.Port < 1 || p.Port > 65535 ||
		len(p.ServerName) > 253 || net.ParseIP(p.ServerName) != nil || !hostShutdownDNSName.MatchString(p.ServerName) ||
		!filepath.IsAbs(p.CAFile) || filepath.Clean(p.CAFile) != p.CAFile || (p.Kind != "ctx" && p.Kind != "gitlab") {
		return fmt.Errorf("invalid host shutdown readiness probe")
	}
	return nil
}

func (p hostShutdownReadinessProbe) check(ctx context.Context) error {
	if err := p.validate(); err != nil {
		return err
	}
	ca, err := fssecure.ReadOwnerOnlyFile(p.CAFile)
	if err != nil || len(ca) == 0 || len(ca) > 64<<10 {
		return fmt.Errorf("host shutdown readiness CA unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return fmt.Errorf("invalid host shutdown readiness CA")
	}
	target := net.JoinHostPort(p.Address, strconv.Itoa(p.Port))
	d := &net.Dialer{}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: p.ServerName},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", target)
		}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	path, query := "/readyz", ""
	if p.Kind == "gitlab" {
		path, query = "/-/readiness", "all=1"
	}
	endpoint := url.URL{Scheme: "https", Host: net.JoinHostPort(p.ServerName, strconv.Itoa(p.Port)), Path: path, RawQuery: query}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fmt.Errorf("invalid host shutdown readiness request")
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("host shutdown readiness endpoint unavailable: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("host shutdown readiness endpoint returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(body) > 4096 {
		return fmt.Errorf("host shutdown readiness response unavailable")
	}
	var result struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("invalid host shutdown readiness response")
	}
	if p.Kind == "ctx" && (!result.OK || result.Status != "ready") || p.Kind == "gitlab" && result.Status != "ok" {
		return fmt.Errorf("host shutdown service is not ready")
	}
	return nil
}
