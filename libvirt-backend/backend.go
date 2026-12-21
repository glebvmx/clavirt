//go:build cgo && libvirt

// Package libvirtbackend is the direct python-libvirt-equivalent DomainBackend (CGO).
// Mutations always re-resolve by UUID at the boundary (never name-only after Lookup).
package libvirtbackend

import (
	"fmt"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/host"
	"github.com/glebvmx/clavirt/internal/policy"
	"libvirt.org/go/libvirt"
)

// Backend implements host.DomainBackend over a live libvirt connection.
type Backend struct {
	Conn *libvirt.Connect
}

func init() {
	// Keep ColdMigrateInactiveXMLFlag aligned with libvirt (cgo builds only).
	if uint(libvirt.DOMAIN_XML_INACTIVE) != ColdMigrateInactiveXMLFlag {
		panic(fmt.Sprintf(
			"ColdMigrateInactiveXMLFlag=%d drifts from libvirt.DOMAIN_XML_INACTIVE=%d",
			ColdMigrateInactiveXMLFlag, uint(libvirt.DOMAIN_XML_INACTIVE),
		))
	}
}

func Open(uri string) (*Backend, error) {
	if uri == "" {
		uri = "qemu:///system"
	}
	conn, err := libvirt.NewConnect(uri)
	if err != nil {
		return nil, err
	}
	return &Backend{Conn: conn}, nil
}

// OpenReadOnly opens a read-only libvirt connection (RO baseline; no mutate).
func OpenReadOnly(uri string) (*Backend, error) {
	if uri == "" {
		uri = "qemu:///system"
	}
	conn, err := libvirt.NewConnectReadOnly(uri)
	if err != nil {
		return nil, err
	}
	return &Backend{Conn: conn}, nil
}

func (b *Backend) Close() error {
	if b == nil || b.Conn == nil {
		return nil
	}
	_, err := b.Conn.Close()
	b.Conn = nil
	return err
}

func (b *Backend) Lookup(name string) (host.LookupResult, error) {
	dom, err := b.Conn.LookupDomainByName(name)
	if err != nil {
		return mapLookupErr(name, "", err)
	}
	defer dom.Free()
	return domainSnapshot(dom)
}

func (b *Backend) LookupByUUID(uuid string) (host.LookupResult, error) {
	dom, err := b.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return mapLookupErr("", uuid, err)
	}
	defer dom.Free()
	return domainSnapshot(dom)
}

func (b *Backend) OpenMutate(name, expectUUID string) (host.MutateHandle, error) {
	if expectUUID == "" {
		return host.MutateHandle{}, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "expected uuid required before host mutate",
		}
	}
	dom, err := b.Conn.LookupDomainByName(name)
	if err != nil {
		_, e := mapLookupErr(name, expectUUID, err)
		if e != nil {
			return host.MutateHandle{}, e
		}
		return host.MutateHandle{}, &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "domain missing",
			Details: map[string]any{"signal": "NO_DOMAIN", "name": name},
		}
	}
	defer dom.Free()
	uuid, err := dom.GetUUIDString()
	if err != nil {
		return host.MutateHandle{}, mapLibvirtErr(err)
	}
	if uuid != expectUUID {
		return host.MutateHandle{}, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "uuid mismatch",
			Details: map[string]any{"expect": expectUUID, "actual": uuid, "name": name},
		}
	}
	// Re-resolve by UUID to pin the same identity the mutate path will use.
	dom2, err := b.Conn.LookupDomainByUUIDString(expectUUID)
	if err != nil {
		return host.MutateHandle{}, mapLibvirtErr(err)
	}
	defer dom2.Free()
	uuid2, err := dom2.GetUUIDString()
	if err != nil {
		return host.MutateHandle{}, mapLibvirtErr(err)
	}
	if uuid2 != expectUUID {
		return host.MutateHandle{}, &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "uuid re-lookup mismatch",
			Details: map[string]any{"expect": expectUUID, "actual": uuid2},
		}
	}
	gotName, _ := dom2.GetName()
	return host.MutateHandle{Name: gotName, UUID: expectUUID, Token: "uuid:" + expectUUID}, nil
}

func (b *Backend) Create(h host.MutateHandle) error {
	return b.withUUIDDomain(h, func(dom *libvirt.Domain) error {
		return dom.Create()
	})
}

func (b *Backend) Shutdown(h host.MutateHandle) error {
	return b.withUUIDDomain(h, func(dom *libvirt.Domain) error {
		return dom.Shutdown()
	})
}

func (b *Backend) Destroy(h host.MutateHandle) error {
	return b.withUUIDDomain(h, func(dom *libvirt.Domain) error {
		return dom.Destroy()
	})
}

func (b *Backend) Undefine(h host.MutateHandle) error {
	return b.withUUIDDomain(h, func(dom *libvirt.Domain) error {
		active, err := dom.IsActive()
		if err != nil {
			return err
		}
		if active {
			return &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "refuse undefine while domain active",
			}
		}
		// No NVRAM erase here — requires UndefineEraseNVRAM after GC path preflight.
		return dom.Undefine()
	})
}

func (b *Backend) UndefineEraseNVRAM(h host.MutateHandle) error {
	return b.withUUIDDomain(h, func(dom *libvirt.Domain) error {
		active, err := dom.IsActive()
		if err != nil {
			return err
		}
		if active {
			return &policy.Error{
				Code:    domain.CodeUnknownState,
				Message: "refuse undefine-nvram while domain active",
			}
		}
		if err := dom.UndefineFlags(libvirt.DOMAIN_UNDEFINE_NVRAM); err != nil {
			return mapLibvirtErr(err)
		}
		return nil
	})
}

func (b *Backend) withUUIDDomain(h host.MutateHandle, fn func(*libvirt.Domain) error) error {
	if h.UUID == "" {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "mutate handle uuid required",
		}
	}
	dom, err := b.Conn.LookupDomainByUUIDString(h.UUID)
	if err != nil {
		return mapLibvirtErr(err)
	}
	defer dom.Free()
	uuid, err := dom.GetUUIDString()
	if err != nil {
		return mapLibvirtErr(err)
	}
	if uuid != h.UUID {
		return &policy.Error{
			Code:    domain.CodeOwnership,
			Message: "mutate handle no longer matches domain (TOCTOU/name reuse)",
			Details: map[string]any{"handle_uuid": h.UUID, "actual_uuid": uuid},
		}
	}
	if err := fn(dom); err != nil {
		return mapLibvirtErr(err)
	}
	return nil
}

func domainSnapshot(dom *libvirt.Domain) (host.LookupResult, error) {
	name, err := dom.GetName()
	if err != nil {
		return host.LookupResult{}, mapLibvirtErr(err)
	}
	uuid, err := dom.GetUUIDString()
	if err != nil {
		return host.LookupResult{}, mapLibvirtErr(err)
	}
	st, _, err := dom.GetState()
	if err != nil {
		return host.LookupResult{}, mapLibvirtErr(err)
	}
	return host.LookupResult{
		Present: true,
		Name:    name,
		UUID:    uuid,
		State:   mapState(st),
	}, nil
}

func mapState(st libvirt.DomainState) string {
	switch st {
	case libvirt.DOMAIN_RUNNING:
		return "running"
	case libvirt.DOMAIN_SHUTOFF:
		return "shutoff"
	case libvirt.DOMAIN_PAUSED:
		return "paused"
	case libvirt.DOMAIN_SHUTDOWN:
		return "stopping"
	default:
		return "other"
	}
}

func mapLookupErr(name, uuid string, err error) (host.LookupResult, error) {
	if isNoDomain(err) {
		return host.LookupResult{Present: false, Name: name, UUID: uuid}, nil
	}
	return host.LookupResult{}, mapLibvirtErr(err)
}

func mapLibvirtErr(err error) error {
	if err == nil {
		return nil
	}
	if isNoDomain(err) {
		return &policy.Error{
			Code:    domain.CodeNotFound,
			Message: "VIR_ERR_NO_DOMAIN",
			Details: map[string]any{"signal": "NO_DOMAIN"},
		}
	}
	return &policy.Error{
		Code:    domain.CodeUnknownState,
		Message: fmt.Sprintf("libvirt: %v", err),
		Details: map[string]any{"libvirt_code": "NOT_NO_DOMAIN"},
	}
}

func isNoDomain(err error) bool {
	if err == nil {
		return false
	}
	lerr, ok := err.(libvirt.Error)
	if !ok {
		return false
	}
	return lerr.Code == libvirt.ERR_NO_DOMAIN
}

// CheckColdData refuses managed-save and libvirt snapshot/checkpoint dependencies.
// It performs reads only and resolves the exact UUID, never a reusable name alone.
func (b *Backend) CheckColdData(name, uuid string) error {
	dom, err := b.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return mapLibvirtErr(err)
	}
	defer dom.Free()
	snap, err := domainSnapshot(dom)
	if err != nil {
		return err
	}
	if snap.Name != name || snap.UUID != uuid || snap.State != "shutoff" {
		return &policy.Error{Code: domain.CodeOwnership, Message: "cold DATA domain identity/state differs"}
	}
	return checkDataDependencies(dom)
}

// CheckSSDDataEraseDependencies refuses an incomplete saved-domain inventory.
// A snapshot or checkpoint can refer to storage absent from live XML.
func (b *Backend) CheckSSDDataEraseDependencies() error {
	domains, err := b.Conn.ListAllDomains(0)
	if err != nil {
		return mapLibvirtErr(err)
	}
	defer func() {
		for _, dom := range domains {
			_ = dom.Free()
		}
	}()
	for _, dom := range domains {
		if err := checkDataDependencies(&dom); err != nil {
			return err
		}
	}
	return nil
}

func checkDataDependencies(dom *libvirt.Domain) error {
	saved, err := dom.HasManagedSaveImage(0)
	if err != nil {
		return mapLibvirtErr(err)
	}
	count, err := dom.SnapshotNum(0)
	if err != nil {
		return mapLibvirtErr(err)
	}
	points, err := dom.ListAllCheckpoints(0)
	if err != nil {
		return mapLibvirtErr(err)
	}
	for i := range points {
		points[i].Free()
	}
	if saved || count != 0 || len(points) != 0 {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "DATA operation refuses managed-save/snapshot/checkpoint dependencies"}
	}
	return nil
}

// DefineXMLOnly defines XML without Create/start (cold destination stays shut off).
func (b *Backend) DefineXMLOnly(xml string) (string, error) {
	dom, err := b.Conn.DomainDefineXML(xml)
	if err != nil {
		return "", mapLibvirtErr(err)
	}
	defer dom.Free()
	uuid, err := dom.GetUUIDString()
	if err != nil {
		return "", mapLibvirtErr(err)
	}
	return strings.ToLower(uuid), nil
}

// DefineAndStart defines domain XML and creates (starts) if inactive.
func (b *Backend) DefineAndStart(xml string) (string, error) {
	uuid, err := b.DefineXMLOnly(xml)
	if err != nil {
		return "", err
	}
	dom, err := b.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return "", mapLibvirtErr(err)
	}
	defer dom.Free()
	active, err := dom.IsActive()
	if err != nil {
		return "", mapLibvirtErr(err)
	}
	if !active {
		if err := dom.Create(); err != nil {
			return "", mapLibvirtErr(err)
		}
	}
	return uuid, nil
}

// LookupUUID returns domain UUID by name; ok=false on NO_DOMAIN only.
func (b *Backend) LookupUUID(name string) (string, bool, error) {
	lr, err := b.Lookup(name)
	if err != nil {
		return "", false, err
	}
	if !lr.Present {
		return "", false, nil
	}
	return strings.ToLower(lr.UUID), true, nil
}

// UndefineKeepStorage destroys if active then undefines domain metadata (disks kept).
func (b *Backend) UndefineKeepStorage(name string) (string, error) {
	dom, err := b.Conn.LookupDomainByName(name)
	if err != nil {
		if isNoDomain(err) {
			return "", nil
		}
		return "", mapLibvirtErr(err)
	}
	defer dom.Free()
	uuid, err := dom.GetUUIDString()
	if err != nil {
		return "", mapLibvirtErr(err)
	}
	active, err := dom.IsActive()
	if err != nil {
		return "", mapLibvirtErr(err)
	}
	if active {
		if err := dom.Destroy(); err != nil {
			return "", mapLibvirtErr(err)
		}
	}
	if err := dom.UndefineFlags(libvirt.DOMAIN_UNDEFINE_NVRAM); err != nil {
		if err2 := dom.Undefine(); err2 != nil {
			return "", mapLibvirtErr(err)
		}
	}
	return strings.ToLower(uuid), nil
}

// DiskSources returns file= paths from domain XML (disk/cdrom/backingStore sources).
func (b *Backend) DiskSources(name string) ([]string, bool, error) {
	dom, err := b.Conn.LookupDomainByName(name)
	if err != nil {
		if isNoDomain(err) {
			return nil, false, nil
		}
		return nil, false, mapLibvirtErr(err)
	}
	defer dom.Free()
	xml, err := dom.GetXMLDesc(0)
	if err != nil {
		return nil, false, mapLibvirtErr(err)
	}
	return parseDiskSources(xml), true, nil
}

// ListNames returns all domain names (running + shutoff).
func (b *Backend) ListNames() ([]string, error) {
	doms, err := b.Conn.ListAllDomains(0)
	if err != nil {
		return nil, mapLibvirtErr(err)
	}
	out := make([]string, 0, len(doms))
	for _, d := range doms {
		name, err := d.GetName()
		_ = d.Free()
		if err != nil {
			return nil, mapLibvirtErr(err)
		}
		out = append(out, name)
	}
	return out, nil
}

// NVRAMPath returns <nvram> path text; domainOK=false on NO_DOMAIN only.
func (b *Backend) NVRAMPath(name string) (string, bool, error) {
	dom, err := b.Conn.LookupDomainByName(name)
	if err != nil {
		if isNoDomain(err) {
			return "", false, nil
		}
		return "", false, mapLibvirtErr(err)
	}
	defer dom.Free()
	xml, err := dom.GetXMLDesc(0)
	if err != nil {
		return "", false, mapLibvirtErr(err)
	}
	return parseNVRAMPath(xml), true, nil
}

// GetXML returns domain XML with libvirt flags 0 (may be live/runtime for a running domain).
// ok=false on NO_DOMAIN only. Other callers that need inactive config must use GetInactiveXMLDesc.
func (b *Backend) GetXML(name string) (string, bool, error) {
	dom, err := b.Conn.LookupDomainByName(name)
	if err != nil {
		if isNoDomain(err) {
			return "", false, nil
		}
		return "", false, mapLibvirtErr(err)
	}
	defer dom.Free()
	xml, err := dom.GetXMLDesc(0)
	if err != nil {
		return "", false, mapLibvirtErr(err)
	}
	return xml, true, nil
}

// GetInactiveXMLDesc returns persistent/inactive domain XML (VIR_DOMAIN_XML_INACTIVE).
// Cold-migrate PLAN + FS PlanResolver use this path. On dump failure there is no fallback to live XML (flags 0).
func (b *Backend) GetInactiveXMLDesc(name string) (string, error) {
	dom, err := b.Conn.LookupDomainByName(name)
	if err != nil {
		if isNoDomain(err) {
			return "", host.ErrNoDomain
		}
		return "", mapLibvirtErr(err)
	}
	defer dom.Free()
	xml, err := fetchColdMigrateInactiveXML(func(flags uint) (string, error) {
		return dom.GetXMLDesc(libvirt.DomainXMLFlags(flags))
	})
	if err != nil {
		return "", mapLibvirtErr(err)
	}
	return xml, nil
}

// GetXMLDesc implements host.DomainBackend for cold-migrate plan discovery (inactive XML only).
func (b *Backend) GetXMLDesc(name string) (string, error) {
	return b.GetInactiveXMLDesc(name)
}

func parseDiskSources(xml string) []string {
	var out []string
	const key = "file='"
	rest := xml
	for {
		i := strings.Index(rest, key)
		if i < 0 {
			break
		}
		rest = rest[i+len(key):]
		j := strings.IndexByte(rest, '\'')
		if j < 0 {
			break
		}
		out = append(out, rest[:j])
		rest = rest[j+1:]
	}
	const key2 = `file="`
	rest = xml
	for {
		i := strings.Index(rest, key2)
		if i < 0 {
			break
		}
		rest = rest[i+len(key2):]
		j := strings.IndexByte(rest, '"')
		if j < 0 {
			break
		}
		out = append(out, rest[:j])
		rest = rest[j+1:]
	}
	return out
}

func parseNVRAMPath(xml string) string {
	// Prefer element text: <nvram ...>/path/to/VARS.fd</nvram>
	const open = "<nvram"
	rest := xml
	for {
		i := strings.Index(rest, open)
		if i < 0 {
			return ""
		}
		rest = rest[i:]
		gt := strings.IndexByte(rest, '>')
		if gt < 0 {
			return ""
		}
		if gt > 0 && rest[gt-1] == '/' {
			// <nvram .../> self-closing — no path text.
			rest = rest[gt+1:]
			continue
		}
		body := rest[gt+1:]
		end := strings.Index(body, "</nvram>")
		if end < 0 {
			return ""
		}
		path := strings.TrimSpace(body[:end])
		if path != "" {
			return path
		}
		rest = body[end+len("</nvram>"):]
	}
}

// Interface assert (compile-time) when built with cgo+libvirt.
// DomainOps (provisioner) is satisfied structurally; do not import provisioner
// here — libvirt-backend builds with -mod=vendor without that package.
var _ host.DomainBackend = (*Backend)(nil)

// GetImportXML binds persistent XML to the physical UUID on one libvirt handle.
func (b *Backend) LookupProjectTransferSource(uuid string) (string, string, error) {
	dom, err := b.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return "", "", mapLibvirtErr(err)
	}
	defer dom.Free()
	snapshot, err := domainSnapshot(dom)
	if err != nil {
		return "", "", err
	}
	persistent, err := dom.IsPersistent()
	if err != nil || !persistent || snapshot.UUID != uuid || snapshot.State != "shutoff" {
		return "", "", fmt.Errorf("exact stopped persistent project domain required")
	}
	managedSave, err := dom.HasManagedSaveImage(0)
	if err != nil || managedSave {
		return "", "", fmt.Errorf("project domain has unresolved managed save state")
	}
	auto, err := dom.GetAutostart()
	if err != nil || auto {
		return "", "", fmt.Errorf("project domain autostart must be disabled")
	}
	once, err := dom.GetAutostartOnce()
	if err != nil || once {
		return "", "", fmt.Errorf("project domain one-time autostart must be disabled")
	}
	return snapshot.Name, snapshot.State, nil
}

func (b *Backend) GetImportXML(uuid string) (string, error) {
	dom, err := b.Conn.LookupDomainByUUIDString(uuid)
	if err != nil {
		return "", mapLibvirtErr(err)
	}
	defer dom.Free()
	return fetchImportXML(dom.IsPersistent, func(flags uint) (string, error) {
		return dom.GetXMLDesc(libvirt.DomainXMLFlags(flags))
	})
}

// ImportPeerXML observes both persistent and runtime refs; it never mutates a domain.
func (b *Backend) ImportPeerXML() ([]string, error) {
	doms, err := b.Conn.ListAllDomains(0)
	if err != nil {
		return nil, mapLibvirtErr(err)
	}
	defer func() {
		for _, d := range doms {
			_ = d.Free()
		}
	}()
	out := []string{}
	for _, d := range doms {
		persistent, err := d.IsPersistent()
		if err != nil {
			return nil, mapLibvirtErr(err)
		}
		active, err := d.IsActive()
		if err != nil {
			return nil, mapLibvirtErr(err)
		}
		if persistent {
			x, err := d.GetXMLDesc(libvirt.DOMAIN_XML_INACTIVE)
			if err != nil {
				return nil, mapLibvirtErr(err)
			}
			out = append(out, x)
		}
		if active || !persistent {
			x, err := d.GetXMLDesc(0)
			if err != nil {
				return nil, mapLibvirtErr(err)
			}
			out = append(out, x)
		}
	}
	return out, nil
}
