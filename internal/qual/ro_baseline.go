package qual

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/host"
)

// RODomainRow is one RO baseline lookup row.
type RODomainRow struct {
	Role     string `json:"role"` // owned | neighbor_ro
	Name     string `json:"name,omitempty"`
	UUID     string `json:"uuid"`
	State    string `json:"state,omitempty"`
	OK       bool   `json:"ok"`
	Err      string `json:"err,omitempty"`
	Presence string `json:"presence"` // present | absent_expected | absent_unexpected | lookup_error
}

// ROBaselineResult is the aggregated RO baseline outcome (no mutate).
type ROBaselineResult struct {
	OK      bool          `json:"ok"`
	Status  string        `json:"status"` // RO_BASELINE | FAIL | ABORT
	RunID   string        `json:"run_id"`
	Mode    string        `json:"mode"`
	URI     string        `json:"uri"`
	Domains []RODomainRow `json:"domains"`
	Checks  []string      `json:"checks"`
	Errors  []string      `json:"errors"`
	Note    string        `json:"note"`
}

// UUIDLookup looks up a domain by UUID (RO).
type UUIDLookup func(uuid string) (host.LookupResult, error)

// EvaluateROBaseline aggregates owned/neighbor lookups.
// Required neighbors: any lookup error or absence → FAIL (no blanket ok:true).
// Owned absence is expected when OwnedAbsentOK (or per-domain ExpectPresent=false);
// otherwise absence is unexpected FAIL.
func EvaluateROBaseline(m Manifest, uri string, lookup UUIDLookup) ROBaselineResult {
	out := ROBaselineResult{
		RunID:  m.RunID,
		Mode:   "read_only",
		URI:    uri,
		Status: "RO_BASELINE",
		OK:     true,
		Note:   "RO baseline only — not a mutate qualification; live Start/Destroy still gated",
		Checks: []string{},
		Errors: []string{},
	}
	check := func(name string, ok bool, detail string) {
		if ok {
			out.Checks = append(out.Checks, "PASS "+name)
			return
		}
		out.OK = false
		out.Status = "FAIL"
		out.Checks = append(out.Checks, "FAIL "+name+": "+detail)
		out.Errors = append(out.Errors, name+": "+detail)
	}

	refs, err := ownedDomainRefs(m)
	if err != nil {
		check("owned_domain_refs", false, err.Error())
		return out
	}
	check("owned_domain_refs", true, fmt.Sprintf("n=%d", len(refs)))

	for i, ref := range refs {
		expectPresent := ownedExpectPresent(m, i, ref)
		r, err := lookup(ref.UUID)
		row := RODomainRow{Role: "owned", Name: ref.Name, UUID: ref.UUID}
		switch {
		case err != nil:
			row.OK = false
			row.Err = err.Error()
			row.Presence = "lookup_error"
			check("owned_lookup:"+ref.UUID, false, err.Error())
		case !r.Present:
			row.Presence = "absent_expected"
			if expectPresent {
				row.Presence = "absent_unexpected"
				row.OK = false
				check("owned_present:"+ref.UUID, false, "owned domain absent but expect_present")
			} else {
				row.OK = true
				check("owned_absent_expected:"+ref.UUID, true, "")
			}
		default:
			row.OK = true
			row.Presence = "present"
			row.State = r.State
			if r.Name != "" {
				row.Name = r.Name
			}
			check("owned_present:"+ref.UUID, true, r.State)
		}
		out.Domains = append(out.Domains, row)
	}

	if len(m.NeighborUUIDsRO) == 0 {
		check("neighbors_required", false, "neighbor_uuids_readonly required for RO baseline")
	}
	for _, u := range m.NeighborUUIDsRO {
		r, err := lookup(u)
		row := RODomainRow{Role: "neighbor_ro", UUID: u}
		switch {
		case err != nil:
			row.OK = false
			row.Err = err.Error()
			row.Presence = "lookup_error"
			check("neighbor_lookup:"+u, false, err.Error())
		case !r.Present:
			row.OK = false
			row.Presence = "absent_unexpected"
			check("neighbor_present:"+u, false, "required neighbor absent")
		default:
			row.OK = true
			row.Presence = "present"
			row.State = r.State
			row.Name = r.Name
			check("neighbor_present:"+u, true, r.State)
		}
		out.Domains = append(out.Domains, row)
	}

	if out.OK {
		out.Status = "RO_BASELINE"
	}
	return out
}

func ownedExpectPresent(m Manifest, idx int, _ DomainRef) bool {
	if len(m.OwnedDomains) > 0 && idx < len(m.OwnedDomains) {
		if m.OwnedDomains[idx].ExpectPresent != nil {
			return *m.OwnedDomains[idx].ExpectPresent
		}
	}
	if m.OwnedAbsentOK {
		return false // RO pre-mutate: absence expected
	}
	return true // default: owned must be present
}
