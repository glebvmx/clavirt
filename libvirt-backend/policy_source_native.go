//go:build cgo && libvirt

package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
)

// Separate from the cold capture reader: no pool refresh, raw-byte reader,
// qemu-img lock bypass, Start/Stop/Define, or writable libvirt connection.
func observeLocalPolicySource(s LocalBackupSource, vm domain.VmRecord) (policySourceObservation, error) {
	var zero policySourceObservation
	if s.bind(vm) != nil {
		return zero, fmt.Errorf("policy source binding invalid")
	}
	b, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return zero, err
	}
	defer b.Close()
	host, err := b.HostUUID()
	if err != nil || host != s.HostUUID {
		return zero, fmt.Errorf("policy source physical host differs")
	}
	pool, err := b.Conn.LookupStoragePoolByName(s.Pool)
	if err != nil {
		return zero, err
	}
	defer pool.Free()
	active, e1 := pool.IsActive()
	persistent, e2 := pool.IsPersistent()
	raw, e3 := pool.GetXMLDesc(0)
	var spec struct {
		Type string `xml:"type,attr"`
		Path string `xml:"target>path"`
	}
	if e1 != nil || e2 != nil || e3 != nil || !active || !persistent || xml.Unmarshal([]byte(raw), &spec) != nil || spec.Type != "dir" || spec.Path != s.Root {
		return zero, fmt.Errorf("policy source pool unavailable/different")
	}
	n := coldDefinitionNode{peer: b, dest: s.metadata(), uuid: host}
	o, err := collectPolicySource(s, vm, executor.ColdMigrateNodeIdentity{ID: s.ID, HostUUID: host}, policySourceReader{
		observe: func() (executor.ColdMigrateDefinitionObservation, error) {
			return n.Observe(vm.LibvirtUUID, vm.LibvirtName)
		},
		runtime: func() (string, error) {
			text, found, e := b.GetXML(vm.LibvirtName)
			if e != nil || !found {
				return "", fmt.Errorf("policy runtime XML unavailable")
			}
			return text, nil
		},
		file: func(path string) (string, error) {
			resolved, e := filepath.EvalSymlinks(path)
			if e != nil || resolved != path {
				return "", fmt.Errorf("policy source symlink/unavailable")
			}
			st, e := os.Lstat(path)
			if e != nil || !st.Mode().IsRegular() {
				return "", fmt.Errorf("policy source non-regular resource")
			}
			v, ok := st.Sys().(*syscall.Stat_t)
			if !ok {
				return "", fmt.Errorf("policy resource native identity unavailable")
			}
			return fmt.Sprintf("%d:%d", v.Dev, v.Ino), nil
		},
	})
	if err != nil {
		return zero, err
	}
	again, e := b.HostUUID()
	if e != nil || again != host {
		return zero, fmt.Errorf("policy source physical identity changed")
	}
	return o, nil
}

// Imported policy observer has no invented pool and no raw reader. Normal ON
// is required only here at initial/final active ownership; capture remains OFF.
func observeImportedPolicySource(s ImportedBackupSource, vm domain.VmRecord) (policySourceObservation, error) {
	var zero policySourceObservation
	if _, err := s.graphInventory(vm); err != nil {
		return zero, err
	}
	root, err := openImportedRoot(s)
	if err != nil {
		return zero, err
	}
	defer unix.Close(root)
	b, err := OpenReadOnly("qemu:///system")
	if err != nil {
		return zero, err
	}
	defer b.Close()
	host, err := b.HostUUID()
	if err != nil || host != s.HostUUID {
		return zero, fmt.Errorf("imported policy physical host differs")
	}
	node := coldDefinitionNode{peer: b, dest: s.metadata(), uuid: host}
	o, err := collectImportedPolicySource(s, vm, s.ColdMigrateNodeIdentity, policySourceReader{
		observe: func() (executor.ColdMigrateDefinitionObservation, error) {
			return node.Observe(vm.LibvirtUUID, vm.LibvirtName)
		},
		runtime: func() (string, error) {
			raw, found, e := b.GetXML(vm.LibvirtName)
			if e != nil || !found {
				return "", fmt.Errorf("imported policy runtime unavailable")
			}
			return raw, nil
		},
		file: func(path string) (string, error) {
			resolved, e := filepath.EvalSymlinks(path)
			if e != nil || resolved != path {
				return "", fmt.Errorf("imported policy file symlink/unavailable")
			}
			st, e := os.Lstat(path)
			if e != nil || !st.Mode().IsRegular() {
				return "", fmt.Errorf("imported policy file absent/nonregular")
			}
			v, ok := st.Sys().(*syscall.Stat_t)
			if !ok || v.Nlink != 1 {
				return "", fmt.Errorf("imported policy file identity/alias invalid")
			}
			if s.contains(path) && v.Uid != s.RootUID {
				return "", fmt.Errorf("imported policy file owner differs")
			}
			return fmt.Sprintf("%d:%d", v.Dev, v.Ino), nil
		},
	})
	if err != nil {
		return zero, err
	}
	again, e := openImportedRoot(s)
	if e != nil {
		return zero, e
	}
	unix.Close(again)
	end, e := b.HostUUID()
	if e != nil || end != host {
		return zero, fmt.Errorf("imported policy physical identity changed")
	}
	return o, nil
}
