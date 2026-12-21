// Package alb renders the Traefik files for a dedicated load-balancer VM.
package alb

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const configDirectory = "/etc/clavirt-alb"

var (
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	httpPath = regexp.MustCompile(`^/[a-zA-Z0-9._~/-]*$`)
)

// Endpoint is a numeric address and port already resolved from a project VM lease.
// The caller that grants access must verify project, VPC, subnet and port policy.
type Endpoint struct {
	IP   netip.Addr `json:"ip"`
	Port uint16     `json:"port"`
}

func (e Endpoint) address() (string, error) {
	if !e.IP.Is4() || !e.IP.IsGlobalUnicast() || e.Port == 0 {
		return "", fmt.Errorf("backend requires a unicast IPv4 address and a nonzero port")
	}
	return netip.AddrPortFrom(e.IP, e.Port).String(), nil
}

type HTTPRoute struct {
	Hostname   string     `json:"hostname"`
	PathPrefix string     `json:"path_prefix"`
	HealthPath string     `json:"health_path"`
	Targets    []Endpoint `json:"targets"`
}

type TraefikConfig struct {
	ListenIP         netip.Addr        `json:"listen_ip"`
	CertificateRef   string            `json:"certificate_ref"`
	HTTPRoutes       []HTTPRoute       `json:"http_routes"`
	GitSSH           Endpoint          `json:"git_ssh"`
	HostCertificates map[string]string `json:"host_certificates,omitempty"`
}

type FileSet struct {
	Static  map[string]any `json:"static"`
	Dynamic map[string]any `json:"dynamic"`
}

func validHostname(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validPath(path string) bool {
	if len(path) > 256 || !httpPath.MatchString(path) || strings.Contains(path, "//") {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (cfg TraefikConfig) Render() (FileSet, error) {
	if !cfg.ListenIP.Is4() || !cfg.ListenIP.IsGlobalUnicast() {
		return FileSet{}, fmt.Errorf("frontend requires a unicast IPv4 address")
	}
	if !dnsLabel.MatchString(cfg.CertificateRef) {
		return FileSet{}, fmt.Errorf("certificate_ref must be a DNS label")
	}
	if len(cfg.HTTPRoutes) == 0 || len(cfg.HTTPRoutes) > 64 {
		return FileSet{}, fmt.Errorf("one to 64 HTTP routes required")
	}
	ssh, err := cfg.GitSSH.address()
	if err != nil {
		return FileSet{}, fmt.Errorf("Git SSH: %w", err)
	}
	routers := make(map[string]any, len(cfg.HTTPRoutes))
	services := make(map[string]any, len(cfg.HTTPRoutes))
	matches := make(map[string]bool, len(cfg.HTTPRoutes))
	hosts := make(map[string]bool, len(cfg.HTTPRoutes))
	for index, route := range cfg.HTTPRoutes {
		if !validHostname(route.Hostname) || !validPath(route.PathPrefix) || !validPath(route.HealthPath) {
			return FileSet{}, fmt.Errorf("HTTP route %d requires a DNS hostname and canonical paths", index+1)
		}
		prefix := strings.TrimSuffix(route.PathPrefix, "/")
		match := fmt.Sprintf("Host(`%s`)", route.Hostname)
		if prefix != "" {
			match += fmt.Sprintf(" && (Path(`%s`) || PathPrefix(`%s/`))", prefix, prefix)
		}
		if matches[match] {
			return FileSet{}, fmt.Errorf("HTTP route %d duplicates a hostname and path prefix", index+1)
		}
		matches[match] = true
		hosts[route.Hostname] = true
		if len(route.Targets) == 0 || len(route.Targets) > 32 {
			return FileSet{}, fmt.Errorf("HTTP route %d requires one to 32 targets", index+1)
		}
		servers := make([]map[string]any, 0, len(route.Targets))
		addresses := make(map[string]bool, len(route.Targets))
		for _, endpoint := range route.Targets {
			address, err := endpoint.address()
			if err != nil {
				return FileSet{}, fmt.Errorf("HTTP route %d: %w", index+1, err)
			}
			if addresses[address] {
				return FileSet{}, fmt.Errorf("HTTP route %d has a duplicate target", index+1)
			}
			addresses[address] = true
			servers = append(servers, map[string]any{"url": "http://" + address})
		}
		name := "http-" + strconv.Itoa(index+1)
		routers[name] = map[string]any{
			"entryPoints": []string{"https"},
			"rule":        match,
			"priority":    len(prefix) + 1,
			"service":     name,
			"tls":         map[string]any{},
		}
		services[name] = map[string]any{"loadBalancer": map[string]any{
			"servers": servers,
			"healthCheck": map[string]any{
				"path":            route.HealthPath,
				"hostname":        route.Hostname,
				"interval":        "5s",
				"timeout":         "2s",
				"followRedirects": false,
				"status":          200,
			},
		}}
	}
	refs := map[string]bool{cfg.CertificateRef: true}
	for host, label := range cfg.HostCertificates {
		if !hosts[host] || !dnsLabel.MatchString(label) {
			return FileSet{}, fmt.Errorf("unknown TLS host or invalid certificate label")
		}
		refs[label] = true
	}
	labels := make([]string, 0, len(refs))
	for ref := range refs {
		labels = append(labels, ref)
	}
	sort.Strings(labels)
	certificates := make([]map[string]any, 0, len(labels))
	for _, ref := range labels {
		path := configDirectory + "/certificates/" + ref
		certificates = append(certificates, map[string]any{"certFile": path + ".crt", "keyFile": path + ".key"})
	}
	return FileSet{
		Static: map[string]any{
			"entryPoints": map[string]any{
				"http": map[string]any{
					"address": netip.AddrPortFrom(cfg.ListenIP, 80).String(),
					"http": map[string]any{"redirections": map[string]any{
						"entryPoint": map[string]any{"to": "https", "scheme": "https", "permanent": true},
					}},
				},
				"https":  map[string]any{"address": netip.AddrPortFrom(cfg.ListenIP, 443).String()},
				"gitSSH": map[string]any{"address": netip.AddrPortFrom(cfg.ListenIP, 2222).String()},
			},
			"providers": map[string]any{"file": map[string]any{
				"directory": configDirectory + "/dynamic",
				"watch":     true,
			}},
		},
		Dynamic: map[string]any{
			"http": map[string]any{"routers": routers, "services": services},
			"tcp": map[string]any{
				"routers": map[string]any{"git-ssh": map[string]any{
					"entryPoints": []string{"gitSSH"},
					"rule":        "HostSNI(`*`)",
					"service":     "git-ssh",
				}},
				"services": map[string]any{"git-ssh": map[string]any{
					"loadBalancer": map[string]any{"servers": []map[string]any{{"address": ssh}}},
				}},
			},
			"tls": map[string]any{
				"certificates": certificates,
				"options":      map[string]any{"default": map[string]any{"sniStrict": true}},
			},
		},
	}, nil
}
