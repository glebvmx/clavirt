package httpserver

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
)

// ApplyProjectTLSProfile applies the listener profile only to UI clients of
// this owner's exact local HTTPS listeners. Independent project endpoints
// retain their own transport and trust policy. OAuth remains explicit.
func (u *OperatorUI) ApplyProjectTLSProfile(listeners map[string]*tls.Config, profile *ProjectTLSProfile, audit func(uint64, uint16) error, certificateAudit ...func(uint64, string) error) error {
	if profile == nil {
		return nil
	}
	if u == nil {
		if profile.ApplyGitLabOAuth {
			return fmt.Errorf("GitLab OAuth TLS policy requires an operator UI")
		}
		return nil
	}
	apply := func(adapter *uiProjectAdapter) error {
		if adapter == nil {
			return nil
		}
		endpoint, err := url.Parse(adapter.config.Endpoint)
		if err != nil || endpoint.Scheme != "https" {
			return fmt.Errorf("invalid configured UI project endpoint")
		}
		if _, local := listeners[endpoint.Host]; !local {
			return nil
		}
		if adapter.client == nil {
			return fmt.Errorf("project client TLS transport unavailable")
		}
		transport, ok := adapter.client.Transport.(*http.Transport)
		if !ok || transport.TLSClientConfig == nil || transport.DialTLS != nil || transport.DialTLSContext != nil {
			return fmt.Errorf("project client TLS transport unavailable")
		}
		transport = transport.Clone()
		if len(transport.TLSNextProto) != 0 {
			return fmt.Errorf("project client TLS protocol handler cannot enforce the profile")
		}
		if err := ApplyProjectTLSProfile(transport.TLSClientConfig, profile, audit, certificateAudit...); err != nil {
			return err
		}
		adapter.client.Transport = transport
		return nil
	}
	if err := apply(u.project); err != nil {
		return err
	}
	for _, adapter := range u.nodeProjects {
		if err := apply(adapter); err != nil {
			return err
		}
	}
	if profile.ApplyGitLabOAuth {
		if u.client == nil {
			return fmt.Errorf("GitLab OAuth TLS policy requires an OAuth client")
		}
		roundTripper := u.client.Transport
		if roundTripper == nil {
			roundTripper = http.DefaultTransport
		}
		transport, ok := roundTripper.(*http.Transport)
		if !ok || transport.DialTLS != nil || transport.DialTLSContext != nil {
			return fmt.Errorf("GitLab OAuth TLS transport cannot enforce the profile")
		}
		transport = transport.Clone()
		if len(transport.TLSNextProto) != 0 {
			return fmt.Errorf("GitLab OAuth TLS protocol handler cannot enforce the profile")
		}
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		}
		if err := ApplyProjectTLSProfile(transport.TLSClientConfig, profile, audit, certificateAudit...); err != nil {
			return fmt.Errorf("GitLab OAuth TLS policy: %w", err)
		}
		client := *u.client
		client.Transport = transport
		previousRedirect := client.CheckRedirect
		client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
			if previousRedirect != nil {
				if err := previousRedirect(request, via); err != nil {
					return err
				}
			}
			return http.ErrUseLastResponse
		}
		u.oauthClient = &client
	}
	return nil
}
