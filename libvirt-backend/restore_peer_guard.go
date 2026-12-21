package libvirtbackend

import (
	"encoding/json"
	"fmt"
	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
	"path/filepath"
	"sort"
)

// Scope is built only from bound server-side original inventory/snapshot and
// sealed target receipt. Every data file, including retained/read-only bases,
// must be disjoint from foreign resources for this first local restore profile.
func restoreProtectedPaths(vm domain.VmRecord, target *store.RestoreTargetReceipt, intent *store.RestoreDefinitionIntent) ([]string, error) {
	paths := map[string]bool{}
	add := func(path string) error {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return fmt.Errorf("restore protected path invalid")
		}
		paths[path] = true
		return nil
	}
	if intent != nil {
		var original executor.BackupSourceObservation
		if json.Unmarshal(intent.NativeJSON, &original) != nil || len(original.Files) == 0 {
			return nil, fmt.Errorf("restore original file proof absent")
		}
		for _, f := range original.Files {
			if err := add(f.SourcePath); err != nil {
				return nil, err
			}
		}
	} else {
		var inv importvm.Preview
		if json.Unmarshal(vm.ImportedInventory, &inv) != nil || inv.NodeID != vm.NodeID || inv.UUID != vm.LibvirtUUID {
			return nil, fmt.Errorf("restore original inventory absent")
		}
		for _, f := range inv.Files {
			switch f.Role {
			case "firmware_loader", "firmware_template", "host_emulator":
				continue
			}
			if err := add(f.Path); err != nil {
				return nil, err
			}
		}
	}
	if target != nil {
		for _, f := range target.Files {
			if filepath.Base(f.Name) != f.Name || f.Name == "" || f.Name == "." || f.Name == ".." {
				return nil, fmt.Errorf("restore target file name invalid")
			}
			if err := add(filepath.Join(target.Root, f.Name)); err != nil {
				return nil, err
			}
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("restore protected data set empty")
	}
	out := []string{}
	for p := range paths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}
func checkRestorePeerScope(node restoreDefinitionNode, vm domain.VmRecord, target *store.RestoreTargetReceipt, intent *store.RestoreDefinitionIntent) error {
	paths, err := restoreProtectedPaths(vm, target, intent)
	if err != nil {
		return err
	}
	return node.CheckRestorePeerIsolation(vm, paths)
}
