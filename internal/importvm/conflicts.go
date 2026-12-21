package importvm

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ResourceRef struct {
	Path     string
	Writable bool
}

func (p Preview) ResourceRefs() []ResourceRef {
	writable := map[string]bool{}
	for _, d := range p.Disks {
		if !d.ReadOnly && len(d.Chain) > 0 {
			writable[d.Chain[0].Filename] = true
		}
	}
	out := []ResourceRef{}
	for _, f := range p.Files {
		out = append(out, ResourceRef{Path: f.Path, Writable: writable[f.Path] || f.Role == "nvram" || f.Role == "character_log"})
	}
	return out
}
func pathsAlias(a, b string) (bool, error) {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true, nil
	}
	x, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	y, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(x, y), nil
}

// Conflicts permits shared read-only dependencies; a writable endpoint may not
// alias any foreign ref, including a foreign backing file or hard link.
func Conflicts(candidate, foreign []ResourceRef) error {
	for _, a := range candidate {
		for _, b := range foreign {
			if !a.Writable && !b.Writable {
				continue
			}
			same, err := pathsAlias(a.Path, b.Path)
			if err != nil {
				return fmt.Errorf("foreign resource unavailable")
			}
			if same {
				return fmt.Errorf("resource referenced by another VM")
			}
		}
	}
	return nil
}
func PeerResources(ctx context.Context, source Source, uuid string) ([]ResourceRef, []string, error) {
	if source.PeerXML == nil || source.PeerChain == nil {
		return nil, nil, fmt.Errorf("peer inventory unavailable")
	}
	xmls, err := source.PeerXML()
	if err != nil {
		return nil, nil, fmt.Errorf("peer inventory unavailable")
	}
	refs := []ResourceRef{}
	macs := []string{}
	for _, raw := range xmls {
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("peer discovery timeout")
		}
		var root node
		if len(raw) > 1<<20 || xml.Unmarshal([]byte(raw), &root) != nil {
			return nil, nil, fmt.Errorf("invalid peer XML")
		}
		peer := root.one("uuid").text()
		if peer == "" {
			return nil, nil, fmt.Errorf("peer UUID unavailable")
		}
		if strings.EqualFold(peer, uuid) {
			continue
		}
		for _, nic := range root.one("devices").all("interface") {
			macs = append(macs, strings.ToLower(nic.one("mac").attr("address")))
		}
		for _, d := range root.one("devices").all("disk") {
			if d.attr("type") != "file" {
				continue
			}
			path := d.one("source").attr("file")
			if path == "" && d.attr("device") == "cdrom" {
				continue
			}
			format := d.one("driver").attr("type")
			chain, err := source.PeerChain(ctx, path, format)
			if err != nil || len(chain) == 0 {
				return nil, nil, fmt.Errorf("peer disk chain unavailable")
			}
			for i, im := range chain {
				refs = append(refs, ResourceRef{Path: im.Filename, Writable: i == 0 && !d.has("readonly")})
			}
		}
		// File-backed character devices are writable even on unadopted peers.
		// Reject unknown shapes rather than omit a possibly aliasing resource.
		for _, dev := range root.one("devices").Children {
			if (dev.Name.Local == "serial" || dev.Name.Local == "console") && dev.attr("type") == "file" {
				path, ok := peerCharacterFile(dev)
				if !ok {
					return nil, nil, fmt.Errorf("unsupported peer character file")
				}
				if _, err := regular(path); err != nil {
					return nil, nil, fmt.Errorf("peer character file unavailable")
				}
				refs = append(refs, ResourceRef{Path: path, Writable: true})
			}
		}
		if nv := root.one("os").one("nvram").text(); nv != "" {
			refs = append(refs, ResourceRef{Path: nv, Writable: true})
		}
	}
	return refs, macs, nil
}
