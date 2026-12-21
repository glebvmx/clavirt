package httpserver

import (
	"bytes"
	"encoding/json"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
	"github.com/glebvmx/clavirt/internal/vpc"
	"net/http"
)

func egressRoute(method string, parts []string) string {
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "v1" {
		return ""
	}
	if len(parts) == 3 {
		if !projectResourceID(parts[2]) || method != "GET" && method != "PUT" && method != "DELETE" {
			return ""
		}
	} else if method != "GET" && method != "POST" {
		return ""
	}
	switch parts[1] {
	case "project-nat-gateways":
		return vpc.NATGateway
	case "project-security-groups":
		return vpc.EgressGroup
	}
	return ""
}

func (s *Server) projectEgressRequest(r *http.Request, parts []string, kind string, body map[string]any, actor string) (int, map[string]any) {
	invalid := func() (int, map[string]any) { return 400, errBody(domain.CodeUsage, "invalid egress request", nil) }
	if r.URL.RawQuery != "" {
		return invalid()
	}
	ex := s.API.Ex
	if r.Method == "GET" {
		if len(body) != 0 {
			return invalid()
		}
		nets, e := ex.Store.ProjectNetworks()
		if e != nil {
			return mapErr(e)
		}
		rows := []vpc.EgressResource{}
		for _, n := range nets {
			for _, row := range n.EgressResources {
				if row.Kind == kind {
					if len(parts) == 3 && row.ID == parts[2] {
						return 200, map[string]any{"resource": row}
					}
					rows = append(rows, row)
				}
			}
		}
		if len(parts) == 3 {
			return 404, errBody(domain.CodeNotFound, "egress object not found", nil)
		}
		return 200, map[string]any{"resources": rows}
	}
	var input struct {
		Token    string           `json:"client_token"`
		Expected *int             `json:"expected_version"`
		VPCID    string           `json:"vpc_id"`
		Name     string           `json:"name"`
		Subnets  []string         `json:"subnet_ids"`
		VMs      []string         `json:"vm_ids"`
		Peers    []string         `json:"peer_vm_ids"`
		Rules    []vpc.EgressRule `json:"egress"`
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return invalid()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || input.Token == "" || len(input.Token) > 256 || input.Expected == nil || !projectResourceID(input.VPCID) {
		return invalid()
	}
	obj := vpc.EgressResource{Kind: kind, VPCID: input.VPCID, Name: input.Name, SubnetIDs: input.Subnets, VMIDs: input.VMs, PeerVMIDs: input.Peers, Egress: input.Rules}
	// Empty optional lists disappear in the journal's JSON representation.
	// Canonicalize before planning so an observed postimage matches after reload.
	if len(obj.SubnetIDs) == 0 {
		obj.SubnetIDs = nil
	}
	if len(obj.VMIDs) == 0 {
		obj.VMIDs = nil
	}
	if len(obj.PeerVMIDs) == 0 {
		obj.PeerVMIDs = nil
	}
	if len(obj.Egress) == 0 {
		obj.Egress = nil
	}
	if len(parts) == 3 {
		obj.ID = parts[2]
	}
	s.Project.bindIntent(body, actor)
	request := store.ProjectNetworkRequest{ID: input.VPCID, ExpectedVersion: *input.Expected, Egress: &store.EgressChange{Resource: obj, Delete: r.Method == "DELETE"}}
	op, plan, err := ex.ExecuteProjectNetwork(r.Context(), request, body["client_token"].(string))
	code, result := opResult(op, err)
	if code == 200 && plan.After != nil && !request.Egress.Delete {
		for _, row := range plan.After.EgressResources {
			if row.Kind == kind && row.Name == obj.Name {
				result["resource"] = row
				return code, result
			}
		}
		return 500, errBody(domain.CodeUnknownState, "missing egress receipt", nil)
	}
	return code, result
}
