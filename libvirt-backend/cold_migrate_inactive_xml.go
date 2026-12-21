package libvirtbackend

import (
	"fmt"
)

// ColdMigrateInactiveXMLFlag is VIR_DOMAIN_XML_INACTIVE = (1 << 1) = 2.
// Source: libvirt:include/libvirt/libvirt-domain.h (virDomainXMLFlags)
// @82459367afc340553216b8af4155a27680465892.
// Cold-migrate PLAN and FS PlanResolver must use this flag — never 0 (live runtime XML).
// Numeric so !cgo tests assert no live fallback; cgo init panics on drift vs libvirt.DOMAIN_XML_INACTIVE.
const ColdMigrateInactiveXMLFlag = 2

var errColdMigrateLiveXMLForbidden = fmt.Errorf(
	"cold-migrate refused live domain XML dump (flags=0); inactive flag required",
)

// coldMigrateXMLDescFlags returns the only allowed dump flags for cold-migrate read-only XML.
func coldMigrateXMLDescFlags() uint {
	return ColdMigrateInactiveXMLFlag
}

// fetchColdMigrateInactiveXML calls dump exactly once with inactive flags.
// On dump error it does not retry with live flags (0).
func fetchColdMigrateInactiveXML(dump func(flags uint) (string, error)) (string, error) {
	flags := coldMigrateXMLDescFlags()
	if flags == 0 {
		return "", errColdMigrateLiveXMLForbidden
	}
	if dump == nil {
		return "", fmt.Errorf("cold-migrate XML dump unset")
	}
	return dump(flags)
}
