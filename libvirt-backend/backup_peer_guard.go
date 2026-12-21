package libvirtbackend

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
)

// Only backing dependencies may be shared. Disk/data/CDROM/NVRAM retain
// conservative exclusion even if a domain happens to mark a root read-only.
// paths must be the complete fresh observed graph, never a caller subset.
func backupPeerReadRefs(o executor.BackupSourceObservation, paths []string) ([]importvm.ResourceRef, error) {
	if len(paths) == 0 || len(paths) != len(o.Files) {
		return nil, fmt.Errorf("backup peer graph incomplete")
	}
	files := map[string]bool{}
	for _, f := range o.Files {
		if _, found := files[f.SourcePath]; found {
			return nil, fmt.Errorf("backup peer graph has duplicate resources")
		}
		switch f.Role {
		case "backing":
			files[f.SourcePath] = false
		case "disk", "data", "cdrom", "nvram":
			files[f.SourcePath] = true
		default:
			return nil, fmt.Errorf("backup peer graph has unknown resource role")
		}
	}
	refs := make([]importvm.ResourceRef, 0, len(paths))
	for _, path := range paths {
		writable, found := files[path]
		if !found {
			return nil, fmt.Errorf("backup peer scope outside fresh graph")
		}
		refs = append(refs, importvm.ResourceRef{Path: path, Writable: writable})
		delete(files, path)
	}
	return refs, nil
}
