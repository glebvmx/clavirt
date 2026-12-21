package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/host"
)

func loadNodeProjects(configs []UIProjectConfig, localProject string) ([]*uiProjectAdapter, error) {
	if len(configs) > 32 {
		return nil, fmt.Errorf("too many node overview projects")
	}
	projects := make([]*uiProjectAdapter, 0, len(configs))
	seen := make(map[string]bool, len(configs))
	for _, config := range configs {
		endpoint, err := url.Parse(config.Endpoint)
		if err != nil || !net.ParseIP(endpoint.Hostname()).IsLoopback() || endpoint.Port() == "" || seen[config.ProjectID] {
			return nil, fmt.Errorf("node overview requires unique projects on explicit loopback TLS listeners")
		}
		adapter, err := loadUIProject(config)
		if err != nil {
			return nil, err
		}
		seen[config.ProjectID] = true
		projects = append(projects, adapter)
	}
	if !seen[localProject] {
		return nil, fmt.Errorf("node overview requires its local project in the inventory")
	}
	return projects, nil
}

type nodeVM struct {
	host.LookupResult
	Project string
}

func (vm nodeVM) DisplayName() string {
	if vm.Project != "" {
		if name, matched := strings.CutPrefix(vm.Name, "p-"+vm.Project+"--"); matched && name != "" {
			return name
		}
	}
	return vm.Name
}

func (vm nodeVM) Status() string {
	switch vm.State {
	case "running":
		return "Работает"
	case "shutoff", "shutdown":
		return "Выключена"
	case "paused", "pmsuspended":
		return "Приостановлена"
	case "blocked":
		return "Заблокирована"
	case "crashed":
		return "Сбой"
	default:
		return "Неизвестно"
	}
}

type nodeNetwork struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	CIDR    string `json:"cidr"`
	VPCID   string `json:"vpc_id"`
	Project string `json:"-"`
}

type nodeProjectInventory struct {
	VMs []struct {
		UUID string `json:"libvirt_uuid"`
	} `json:"vms"`
	Networks   []nodeNetwork `json:"networks"`
	VMsOK      bool          `json:"-"`
	NetworksOK bool          `json:"-"`
}

// Only these fixed GETs use the viewer binding. Browser state never selects
// an API endpoint, request path, credential, or returned fields.
func (a *uiProjectAdapter) readNodeInventory(ctx context.Context) nodeProjectInventory {
	result := nodeProjectInventory{}
	if status, _ := a.metadataForRole(ctx, "viewer"); status != http.StatusOK {
		return result
	}
	if status, payload := a.request(ctx, http.MethodGet, "/v1/vms", nil); status == http.StatusOK {
		result.VMsOK = decodeNodeField(payload, "vms", &result.VMs)
	}
	if status, payload := a.request(ctx, http.MethodGet, "/v1/project-networks", nil); status == http.StatusOK {
		result.NetworksOK = decodeNodeField(payload, "networks", &result.Networks)
	}
	return result
}

func decodeNodeField(payload map[string]any, field string, out any) bool {
	rows, exists := payload[field]
	if !exists {
		return false
	}
	raw, err := json.Marshal(rows)
	return err == nil && json.Unmarshal(raw, out) == nil
}

type nodeOverview struct {
	VMs             []nodeVM
	VPCs            []nodeNetwork
	Subnets         []nodeNetwork
	Unavailable     []string
	HostUnavailable bool
	CSRF            string
}

func (s *Server) serveNodeOverview(w http.ResponseWriter, r *http.Request, session uiSession) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	page := nodeOverview{CSRF: session.csrf}
	projects := s.Operator.nodeProjects
	snapshots := make([]nodeProjectInventory, len(projects))
	var inputs sync.WaitGroup
	for i, adapter := range projects {
		inputs.Add(1)
		go func(i int, adapter *uiProjectAdapter) {
			defer inputs.Done()
			snapshots[i] = adapter.readNodeInventory(ctx)
		}(i, adapter)
	}
	var domains []host.LookupResult
	if s.OperatorDomains != nil {
		var err error
		domains, err = s.OperatorDomains(ctx)
		page.HostUnavailable = err != nil
	} else {
		page.HostUnavailable = true
	}
	inputs.Wait()

	const ambiguousOwner = "Несколько записей"
	owners := make(map[string]string)
	for i, snapshot := range snapshots {
		project := projects[i].config.ProjectID
		if !snapshot.VMsOK || !snapshot.NetworksOK {
			page.Unavailable = append(page.Unavailable, project)
		}
		if snapshot.VMsOK {
			for _, vm := range snapshot.VMs {
				uuid := strings.ToLower(vm.UUID)
				if uuid == "" {
					continue
				}
				if owner, exists := owners[uuid]; exists && owner != project {
					owners[uuid] = ambiguousOwner
				} else {
					owners[uuid] = project
				}
			}
		}
		if snapshot.NetworksOK {
			for _, network := range snapshot.Networks {
				network.Project = project
				if network.VPCID == "" {
					page.VPCs = append(page.VPCs, network)
				} else {
					page.Subnets = append(page.Subnets, network)
				}
			}
		}
	}
	for _, vm := range domains {
		project := owners[strings.ToLower(vm.UUID)]
		// A local viewer's inventory is limited to VMs reported by its configured project viewers.
		if session.userID == 0 && (project == "" || project == ambiguousOwner) {
			continue
		}
		page.VMs = append(page.VMs, nodeVM{LookupResult: vm, Project: project})
	}
	sort.Slice(page.VMs, func(i, j int) bool {
		if page.VMs[i].Name == page.VMs[j].Name {
			return page.VMs[i].UUID < page.VMs[j].UUID
		}
		return page.VMs[i].Name < page.VMs[j].Name
	})

	var body bytes.Buffer
	if nodeOverviewHTML.Execute(&body, page) != nil {
		http.Error(w, "Обзор недоступен", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Referrer-Policy", "same-origin")
	writeHTML(w, http.StatusOK, body.String())
}

var nodeOverviewHTML = template.Must(template.New("node-overview").Funcs(versionFuncs).Parse(`<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Clavirt — обзор узла</title>
<link rel="stylesheet" href="/ui/node/style.css">
</head><body><main>
<header><div><p class="eyebrow">CLAVIRT</p><h1>Обзор узла</h1>{{with release}}<small title="{{.commit}}">{{.version}} · {{.channel}} · сборка {{.build}} · <code>{{printf "%.12s" .commit}}</code> · <a href="{{.updates}}" target="_blank" rel="noopener noreferrer">Обновления</a></small>{{end}}</div>
<form action="/ui/logout" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="subtle" type="submit">Выйти</button></form></header>
<nav class="toolbar" aria-label="Разделы обзора"><a class="subtle" href="#vms">Виртуальные машины</a><a class="subtle" href="#vpcs">VPC и подсети</a><a class="subtle" href="/ui/login">Вход оператора</a></nav>
{{if .HostUnavailable}}<p class="notice" role="status">Физический список VM неполон. Libvirt не вернул все данные.</p>{{end}}
{{if .Unavailable}}<p class="notice" role="status">Данные проектов неполны: {{range .Unavailable}}<strong>{{.}}</strong> {{end}}</p>{{end}}
<section id="vms"><div class="section-title"><h2>Виртуальные машины</h2></div>
<div class="vm-grid">{{range .VMs}}<article class="vm-card">
<div class="section-title"><h3>{{.DisplayName}}</h3><span class="badge{{if ne .State "running"}} warn{{end}}" title="{{.State}}">{{.Status}}</span></div>
{{if .Project}}<p class="muted">{{.Project}}</p>{{end}}
<details><summary>Идентификатор</summary><p><code>{{.UUID}}</code></p></details>
</article>{{else}}<p class="muted">Нет виртуальных машин.</p>{{end}}</div>
</section>
<section id="vpcs"><div class="section-title"><h2>VPC</h2></div>
<div class="vm-grid">{{range .VPCs}}{{template "network" .}}{{else}}<p class="muted">Нет VPC.</p>{{end}}</div>
<div class="section-title"><h2>Подсети</h2></div>
<div class="vm-grid">{{range .Subnets}}{{template "network" .}}{{else}}<p class="muted">Нет подсетей.</p>{{end}}</div>
</section></main></body></html>
{{define "network"}}<article class="vm-card"><h3>{{.Name}}</h3><p class="muted">{{.Project}}{{if .CIDR}} · {{.CIDR}}{{end}}</p>
<details><summary>Идентификаторы</summary><p><code>{{.ID}}</code></p>{{if .VPCID}}<p>VPC <code>{{.VPCID}}</code></p>{{end}}</details></article>{{end}}`))
