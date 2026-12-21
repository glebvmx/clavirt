package httpserver

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// ProjectTLSConsumerCheck reports whether a configured UI client matches a local listener.
type ProjectTLSConsumerCheck struct {
	Consumer string
	Status   string
	Local    bool
}

// CheckProjectTLSConsumers tests configured UI clients bound to this process's
// listeners. Remote endpoints are reported without making a network request.
func (u *OperatorUI) CheckProjectTLSConsumers(listeners map[string]*tls.Config, profile *ProjectTLSProfile) []ProjectTLSConsumerCheck {
	var checks []ProjectTLSConsumerCheck
	if u == nil {
		return checks
	}
	check := func(kind string, adapter *uiProjectAdapter) {
		if adapter == nil {
			return
		}
		result := ProjectTLSConsumerCheck{Consumer: kind + "/" + adapter.config.ProjectID, Status: "unknown"}
		endpoint, err := url.Parse(adapter.config.Endpoint)
		if err != nil || endpoint.Scheme != "https" {
			checks = append(checks, result)
			return
		}
		server, local := listeners[endpoint.Host]
		result.Local = local
		transport, ok := adapter.client.Transport.(*http.Transport)
		if local && server != nil && ok && transport.TLSClientConfig != nil {
			client := transport.TLSClientConfig.Clone()
			if client.ServerName == "" {
				client.ServerName = endpoint.Hostname()
			}
			handshake, err := checkProjectTLSHandshake(server, client, profile)
			if err == nil && !handshake.violation {
				name := tls.CipherSuiteName(handshake.suite)
				if handshake.version == tls.VersionTLS13 || handshake.version == tls.VersionTLS12 && strings.HasPrefix(name, "TLS_ECDHE_") && (strings.Contains(name, "_GCM_") || strings.Contains(name, "_CHACHA20_POLY1305")) {
					result.Status = "compatible"
				}
			} else if !errors.Is(err, errProjectTLSProbeIncomplete) {
				result.Status = "incompatible"
			}
		}
		checks = append(checks, result)
	}
	check("operator-ui", u.project)
	for _, adapter := range u.nodeProjects {
		check("node-viewer", adapter)
	}
	return checks
}
