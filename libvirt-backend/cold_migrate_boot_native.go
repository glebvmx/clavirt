//go:build cgo && libvirt

package libvirtbackend

// Read-only and UUID-bound. No SetAutostart/SetAutostartOnce or power mutation.
// The same guard is invoked during preview, under admission and between effects.
func (b *Backend) ColdMigrateSourceBootGuard(uuid string) error {
	dom, err := b.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return migrationBootUnknown("migration source boot identity unavailable")
	}
	defer dom.Free()
	s, err := domainSnapshot(dom)
	if err != nil {
		return migrationBootUnknown("migration source boot state unknown")
	}
	persistent, err := dom.IsPersistent()
	if err != nil {
		return migrationBootUnknown("migration source persistence unknown")
	}
	auto, once, err := readMigrationBootFlags(b.Conn.GetLibVersion, dom.GetAutostart, dom.GetAutostartOnce)
	if err != nil {
		return err
	}
	return validateMigrationSourceBoot(uuid, s, persistent, auto, once)
}
