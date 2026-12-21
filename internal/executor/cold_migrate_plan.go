package executor

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// ColdMigrateFile is one source object to copy into owned dest staging.
type ColdMigrateFile struct {
	SourceAbs string
	DestRel   string
	SizeBytes int64  `json:"size_bytes,omitempty"`
	Role      string `json:"role,omitempty"`
}

// ColdMigratePlan is discovered from source domain XML (full file= chain + NVRAM).
type ColdMigratePlan struct {
	Name              string
	UUID              string
	DomainXML         string // original XML (paths still source-absolute)
	Files             []ColdMigrateFile
	NVRAMRel          string // DestRel for NVRAM when present
	TransferBytes     int64
	SourceFingerprint string
	Networks          []ColdMigrateNetworkFact `json:"networks,omitempty"`
}

var (
	planUUIDRe   = regexp.MustCompile(`(?i)<uuid>\s*([^<]+)\s*</uuid>`)
	planNameRe   = regexp.MustCompile(`(?i)<name>\s*([^<]+)\s*</name>`)
	planFileSqRe = regexp.MustCompile(`(?i)file='([^']+)'`)
	planFileDqRe = regexp.MustCompile(`(?i)file="([^"]+)"`)
	planNVRAMRe  = regexp.MustCompile(`(?i)<nvram[^>]*>\s*([^<]+)\s*</nvram>`)
)

// DiscoverColdMigratePlan parses domain XML for UUID/name and every file= source
// (disk, cdrom, backingStore chain entries). Basenames must be unique.
func DiscoverColdMigratePlan(domainXML string) (ColdMigratePlan, error) {
	xml := strings.TrimSpace(domainXML)
	if xml == "" {
		return ColdMigratePlan{}, &policy.Error{Code: domain.CodeUsage, Message: "empty domain XML"}
	}
	um := planUUIDRe.FindStringSubmatch(xml)
	nm := planNameRe.FindStringSubmatch(xml)
	if um == nil || nm == nil {
		return ColdMigratePlan{}, &policy.Error{Code: domain.CodePolicyDeny, Message: "domain XML missing name/uuid"}
	}
	plan := ColdMigratePlan{
		Name:      strings.TrimSpace(nm[1]),
		UUID:      strings.ToLower(strings.TrimSpace(um[1])),
		DomainXML: xml,
	}
	seenAbs := map[string]struct{}{}
	usedBase := map[string]string{} // basename -> abs
	addFile := func(raw string) error {
		abs := filepath.Clean(raw)
		if !filepath.IsAbs(abs) {
			return &policy.Error{
				Code:    domain.CodePolicyDeny,
				Message: "domain disk path must be absolute",
				Details: map[string]any{"path": abs},
			}
		}
		if _, ok := seenAbs[abs]; ok {
			return nil
		}
		seenAbs[abs] = struct{}{}
		base := filepath.Base(abs)
		if prev, ok := usedBase[base]; ok && prev != abs {
			return &policy.Error{
				Code:    domain.CodeConflict,
				Message: "basename collision in disk chain",
				Details: map[string]any{"basename": base, "a": prev, "b": abs},
			}
		}
		usedBase[base] = abs
		plan.Files = append(plan.Files, ColdMigrateFile{SourceAbs: abs, DestRel: base})
		return nil
	}
	for _, m := range planFileSqRe.FindAllStringSubmatch(xml, -1) {
		if err := addFile(m[1]); err != nil {
			return ColdMigratePlan{}, err
		}
	}
	for _, m := range planFileDqRe.FindAllStringSubmatch(xml, -1) {
		if err := addFile(m[1]); err != nil {
			return ColdMigratePlan{}, err
		}
	}
	if len(plan.Files) == 0 {
		return ColdMigratePlan{}, &policy.Error{Code: domain.CodePolicyDeny, Message: "domain XML has no file= disk sources"}
	}
	if nv := planNVRAMRe.FindStringSubmatch(xml); nv != nil {
		abs := filepath.Clean(strings.TrimSpace(nv[1]))
		if abs == "" {
			return ColdMigratePlan{}, &policy.Error{Code: domain.CodePolicyDeny, Message: "empty nvram path"}
		}
		if !filepath.IsAbs(abs) {
			return ColdMigratePlan{}, &policy.Error{Code: domain.CodePolicyDeny, Message: "nvram path must be absolute"}
		}
		base := filepath.Base(abs)
		if prev, ok := usedBase[base]; ok && prev != abs {
			return ColdMigratePlan{}, &policy.Error{
				Code:    domain.CodeConflict,
				Message: "nvram basename collides with disk",
				Details: map[string]any{"basename": base},
			}
		}
		usedBase[base] = abs
		plan.Files = append(plan.Files, ColdMigrateFile{SourceAbs: abs, DestRel: base})
		plan.NVRAMRel = base
	}
	return plan, nil
}

// RewriteDomainXMLForDest replaces each source abs path with destDir/DestRel.
func (p ColdMigratePlan) RewriteDomainXMLForDest(destDir string) string {
	out := p.DomainXML
	for _, f := range p.Files {
		destAbs := filepath.Join(destDir, filepath.FromSlash(f.DestRel))
		out = strings.ReplaceAll(out, f.SourceAbs, destAbs)
	}
	return out
}

// BindPlanToVM checks plan identity against journal VM record.
func BindPlanToVM(plan ColdMigratePlan, vm domain.VmRecord) error {
	expectName := vm.LibvirtName
	if expectName == "" {
		expectName = vm.Name
	}
	if expectName != "" && plan.Name != expectName {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "domain XML name mismatch vs vm record",
			Details: map[string]any{"xml": plan.Name, "vm": expectName},
		}
	}
	if vm.LibvirtUUID != "" && strings.ToLower(vm.LibvirtUUID) != plan.UUID {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "domain XML uuid mismatch vs vm record",
			Details: map[string]any{"xml": plan.UUID, "vm": vm.LibvirtUUID},
		}
	}
	return nil
}

// ColdMigrateDomainName is the libvirt lookup name for plan/XML discovery.
func ColdMigrateDomainName(vm domain.VmRecord) string {
	if strings.TrimSpace(vm.LibvirtName) != "" {
		return vm.LibvirtName
	}
	return vm.Name
}

// ColdMigrateGetXML is a read-only inactive domain XML lookup (no host mutate).
type ColdMigrateGetXML func(name string) (string, error)

// ColdMigrateXMLProviderFromGetXML wires PlanColdMigrate to the same inactive XML
// getter used by FilesystemColdMigrateTransport.PlanResolver (GetInactiveXMLDesc).
func ColdMigrateXMLProviderFromGetXML(getXML ColdMigrateGetXML) ColdMigrateXMLProvider {
	return func(vm domain.VmRecord) (string, error) {
		name := ColdMigrateDomainName(vm)
		if strings.TrimSpace(name) == "" {
			return "", &policy.Error{Code: domain.CodeUsage, Message: "missing domain name for cold-migrate XML"}
		}
		if getXML == nil {
			return "", &policy.Error{
				Code:    domain.CodeNotFound,
				Message: "cold-migrate GetXML unset",
				Details: map[string]any{"signal": "XML_PROVIDER_UNAVAILABLE"},
			}
		}
		return getXML(name)
	}
}

// ColdMigratePlanResolverFromGetXML shares DiscoverColdMigratePlan with the XML provider path.
// BindPlanToVM remains in FilesystemColdMigrateTransport.resolvePlan / PlanColdMigrate.
func ColdMigratePlanResolverFromGetXML(getXML ColdMigrateGetXML) ColdMigratePlanResolver {
	prov := ColdMigrateXMLProviderFromGetXML(getXML)
	return func(vm domain.VmRecord) (ColdMigratePlan, error) {
		xml, err := prov(vm)
		if err != nil {
			return ColdMigratePlan{}, err
		}
		return DiscoverColdMigratePlan(xml)
	}
}
