package executor

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

var (
	xmlUUIDRe  = regexp.MustCompile(`(?i)<uuid>\s*([^<]+)\s*</uuid>`)
	xmlNameRe  = regexp.MustCompile(`(?i)<name>\s*([^<]+)\s*</name>`)
	xmlDiskRe  = regexp.MustCompile(`(?i)<source\s+file=['\"]([^'\"]+)['\"]`)
	xmlNVRAMRe = regexp.MustCompile(`(?i)<nvram[^>]*>\s*([^<]+)\s*</nvram>`)
	rfcUUIDRe  = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ValidateColdMigrateDefineArts fail-closed checks XML identity + disk/NVRAM paths
// against verified destDir artifacts before any libvirt define.
func ValidateColdMigrateDefineArts(vm domain.VmRecord, destDir string, arts ColdMigrateDefineArts) error {
	xml := strings.TrimSpace(arts.DomainXML)
	if xml == "" {
		return &policy.Error{
			Code:    domain.CodeUsage,
			Message: "cold migrate DomainXML required for define",
			Details: map[string]any{"reason": string(ColdMigrateRefuseDefineNotCapable)},
		}
	}
	um := xmlUUIDRe.FindStringSubmatch(xml)
	if um == nil {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "DomainXML missing <uuid>"}
	}
	uuid := strings.ToLower(strings.TrimSpace(um[1]))
	if uuid == "" {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "DomainXML empty <uuid>"}
	}
	// Production libvirt UUIDs are RFC4122; unit Fake may use vm-<nano> stand-ins.
	if vm.LibvirtUUID != "" && rfcUUIDRe.MatchString(vm.LibvirtUUID) && !rfcUUIDRe.MatchString(uuid) {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "DomainXML uuid not RFC4122"}
	}
	if vm.LibvirtUUID != "" && strings.ToLower(vm.LibvirtUUID) != uuid {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "DomainXML uuid mismatch vs vm record",
			Details: map[string]any{"xml": uuid, "vm": vm.LibvirtUUID},
		}
	}
	nm := xmlNameRe.FindStringSubmatch(xml)
	if nm == nil {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "DomainXML missing <name>"}
	}
	name := strings.TrimSpace(nm[1])
	expectName := vm.LibvirtName
	if expectName == "" {
		expectName = vm.Name
	}
	if expectName != "" && name != expectName {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "DomainXML name mismatch vs vm record",
			Details: map[string]any{"xml": name, "vm": expectName},
		}
	}

	// Every RelPath must appear as a file= source pointing at destDir/rel (or basename match under destDir).
	for _, rel := range arts.RelPaths {
		abs := filepath.Join(destDir, filepath.FromSlash(rel))
		if _, err := os.Lstat(abs); err != nil {
			return &policy.Error{
				Code:    domain.CodeNotFound,
				Message: "verified disk missing at define",
				Details: map[string]any{"path": abs},
			}
		}
		if !xmlContainsPath(xml, abs) && !xmlContainsPath(xml, filepath.Base(abs)) {
			return &policy.Error{
				Code:    domain.CodePolicyDeny,
				Message: "DomainXML disk chain missing verified object",
				Details: map[string]any{"path": abs, "rel": rel},
			}
		}
	}
	if arts.NVRAMRel != "" {
		abs := filepath.Join(destDir, filepath.FromSlash(arts.NVRAMRel))
		if _, err := os.Lstat(abs); err != nil {
			return &policy.Error{Code: domain.CodeNotFound, Message: "NVRAM artifact missing", Details: map[string]any{"path": abs}}
		}
		nv := xmlNVRAMRe.FindStringSubmatch(xml)
		if nv == nil || !pathEqualLoose(strings.TrimSpace(nv[1]), abs) {
			return &policy.Error{
				Code:    domain.CodePolicyDeny,
				Message: "DomainXML nvram path mismatch",
				Details: map[string]any{"path": abs},
			}
		}
	}
	return nil
}

func xmlContainsPath(xml, path string) bool {
	for _, m := range xmlDiskRe.FindAllStringSubmatch(xml, -1) {
		if pathEqualLoose(m[1], path) {
			return true
		}
	}
	return strings.Contains(xml, path)
}

func pathEqualLoose(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if a == b {
		return true
	}
	// Allow XML to reference basename when dest path is under owned destDir.
	return filepath.Base(a) == filepath.Base(b)
}

// LibvirtColdMigrateDefiner defines domain XML via injectable ops (no auto-start).
type LibvirtColdMigrateDefiner struct {
	// DefineXMLOnly must map to DomainDefineXML without Create/start.
	DefineXMLOnly func(xml string) (definedUUID string, err error)
	// LookupName reports whether dest already has the domain name (collision).
	LookupName func(name string) (present bool, uuid string, err error)
}

func (d *LibvirtColdMigrateDefiner) DefineCold(vm domain.VmRecord, destNode, destDir string, arts ColdMigrateDefineArts) error {
	if d == nil || d.DefineXMLOnly == nil {
		return &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "libvirt define ops not configured",
			Details: map[string]any{"reason": string(ColdMigrateRefuseDefineNotCapable)},
		}
	}
	if err := ValidateColdMigrateDefineArts(vm, destDir, arts); err != nil {
		return err
	}
	name := vm.LibvirtName
	if name == "" {
		name = vm.Name
	}
	if d.LookupName != nil {
		present, uuid, err := d.LookupName(name)
		if err != nil {
			return err
		}
		if present {
			return &policy.Error{
				Code:    domain.CodeConflict,
				Message: "dest domain name already defined",
				Details: map[string]any{
					"reason": string(ColdMigrateRefuseDestCollision),
					"name":   name,
					"uuid":   uuid,
				},
			}
		}
	}
	gotUUID, err := d.DefineXMLOnly(arts.DomainXML)
	if err != nil {
		return err
	}
	if vm.LibvirtUUID != "" && gotUUID != "" && strings.ToLower(gotUUID) != strings.ToLower(vm.LibvirtUUID) {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: fmt.Sprintf("defined uuid %s != vm uuid %s", gotUUID, vm.LibvirtUUID),
		}
	}
	return nil
}

// RecordingColdMigrateDefiner is offline test double — records define, no libvirt.
type RecordingColdMigrateDefiner struct {
	Calls int
	Last  ColdMigrateDefineArts
}

func (d *RecordingColdMigrateDefiner) DefineCold(vm domain.VmRecord, destNode, destDir string, arts ColdMigrateDefineArts) error {
	if err := ValidateColdMigrateDefineArts(vm, destDir, arts); err != nil {
		return err
	}
	d.Calls++
	d.Last = arts
	return nil
}
