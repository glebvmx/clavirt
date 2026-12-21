package provisioner

// DomainOps is the libvirt define/undefine surface (implemented by libvirt-backend).
type DomainOps interface {
	DefineAndStart(xml string) (uuid string, err error)
	LookupUUID(name string) (uuid string, ok bool, err error)
	UndefineKeepStorage(name string) (priorUUID string, err error)
	// DiskSources returns file disk/cdrom paths for ownership reference checks.
	// ok=false means domain absent (NO_DOMAIN only).
	DiskSources(name string) (paths []string, ok bool, err error)
	// ListNames returns all domain names (active + inactive).
	ListNames() ([]string, error)
	// NVRAMPath returns the <nvram>text</nvram> path when present.
	// domainOK=false means NO_DOMAIN; path="" means domain exists but no nvram element.
	NVRAMPath(name string) (path string, domainOK bool, err error)
	// GetXML returns domain XML. ok=false means domain absent (NO_DOMAIN only).
	GetXML(name string) (xml string, ok bool, err error)
}
