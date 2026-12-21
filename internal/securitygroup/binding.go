package securitygroup

import (
	"encoding/json"
	"fmt"
	"sort"
)

// Request carries logical membership only. Device/MAC/IP/UUID/ifindex are never
// accepted from a client; a server-side reader must obtain Binding separately.
type Request struct {
	ExpectedVersion int      `json:"expected_version"`
	Token           string   `json:"client_token"`
	Groups          []Group  `json:"groups"`
	Members         []Member `json:"members"`
	Rebind          bool     `json:"rebind,omitempty"`
}

type Member struct {
	VMID    string   `json:"vm_id"`
	Version int      `json:"expected_vm_version"`
	Groups  []string `json:"groups"`
}

type Binding struct {
	VMID     string `json:"vm_id"`
	Version  int    `json:"vm_version"`
	UUID     string `json:"uuid"`
	NodeID   string `json:"node_id"`
	Name     string `json:"name"`
	Network  string `json:"network,omitempty"`
	IfIndex  int    `json:"ifindex"`
	Device   string `json:"device"`
	MAC      string `json:"mac"`
	IPv4     string `json:"ipv4"`
	LinkDown bool   `json:"link_down"`
}

// Bind validates both the logical request and its separately read identities.
// Compile canonicalizes the group graph; no host I/O or journal mutation occurs.
func Bind(input Request, bindings []Binding) (Request, Plan, error) {
	var zero Request
	var empty Plan
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > MaxInput {
		return zero, empty, fmt.Errorf("bounded request required")
	}
	var r Request
	if err = json.Unmarshal(raw, &r); err != nil {
		return zero, empty, err
	}
	if r.ExpectedVersion < 0 || len(r.Token) == 0 || len(r.Token) > 256 || len(r.Members) == 0 || len(r.Members) > 64 || len(bindings) != len(r.Members) {
		return zero, empty, fmt.Errorf("version/token and 1..64 exact members required")
	}
	byID := map[string]Binding{}
	indexes := map[int]bool{}
	uuids := map[string]bool{}
	node := ""
	for _, b := range bindings {
		if b.VMID == "" || b.Version < 1 || b.IfIndex < 1 || indexes[b.IfIndex] || b.UUID == "" || uuids[b.UUID] || b.NodeID == "" || b.Name == "" || (node != "" && node != b.NodeID) {
			return zero, empty, fmt.Errorf("incomplete/duplicate or foreign-node authoritative binding")
		}
		if _, ok := byID[b.VMID]; ok {
			return zero, empty, fmt.Errorf("duplicate VM binding")
		}
		byID[b.VMID] = b
		indexes[b.IfIndex] = true
		uuids[b.UUID] = true
		node = b.NodeID
	}
	p := Policy{Profile: Profile, Groups: r.Groups}
	seen := map[string]bool{}
	for i := range r.Members {
		m := &r.Members[i]
		b, ok := byID[m.VMID]
		if !ok || seen[m.VMID] || m.Version < 1 || b.Version != m.Version {
			return zero, empty, fmt.Errorf("member binding/version differs")
		}
		seen[m.VMID] = true
		if err := uniqueNames(m.Groups); err != nil {
			return zero, empty, err
		}
		sort.Strings(m.Groups)
		p.Ports = append(p.Ports, Port{ID: m.VMID, Device: b.Device, MAC: b.MAC, IPv4: b.IPv4, Groups: m.Groups})
	}
	plan, err := Compile(p)
	if err != nil {
		return zero, empty, err
	}
	r.Groups = plan.Policy.Groups
	sort.Slice(r.Members, func(i, j int) bool { return r.Members[i].VMID < r.Members[j].VMID })
	return r, plan, nil
}
