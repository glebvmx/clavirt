package importvm

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// RestoreIsolation proves only local filesystem/peer exclusion. It is not a VM
// cold-state proof, journal fence, byte verification or permission to mutate.
// Every protected file is exclusive for this operation, even a read-only base.
type RestoreIsolation struct {
	Schema         int    `json:"schema"`
	TargetUUID     string `json:"target_uuid"`
	PeerDomains    int    `json:"peer_domains"`
	PeerViews      int    `json:"peer_views"`
	PeerResources  int    `json:"peer_resources"`
	ProtectedFiles int    `json:"protected_files"`
	AbsentFiles    int    `json:"absent_files"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
}
type restorePeerFile struct {
	Path, Identity string
	Writable       bool
}
type restorePeerSnapshot struct {
	Views   []string
	Graphs  []string
	Refs    []restorePeerFile
	Domains int
}

// CheckRestoreIsolation requires trusted LOCAL readers. Before/after snapshots
// include persistent and live XML plus independently probed full image chains.
// Live peer bytes/mtime may change; only their resource identity/graph must stay.
func CheckRestoreIsolation(ctx context.Context, source Source, uuid, name string, paths []string) (RestoreIsolation, error) {
	var out RestoreIsolation
	if !restoreUUID(uuid) || name == "" || len(paths) == 0 || len(paths) > 128 || source.PeerXML == nil || source.PeerChain == nil {
		return out, fmt.Errorf("restore isolation binding/readers absent")
	}
	protected := map[string]string{}
	identities := map[string]string{}
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		id, err := restoreProtectedIdentity(p)
		if err != nil {
			return out, err
		}
		if id != "absent" {
			if old := identities[id]; old != "" && old != p {
				return out, fmt.Errorf("restore protected files alias each other")
			}
		}
		protected[p] = id
		identities[id] = p
	}
	before, err := restorePeerView(ctx, source, uuid, name)
	if err != nil {
		return out, err
	}
	if err = restorePeerConflicts(protected, before.Refs); err != nil {
		return out, err
	}
	after, err := restorePeerView(ctx, source, uuid, name)
	if err != nil {
		return out, err
	}
	if !reflect.DeepEqual(before, after) {
		return out, fmt.Errorf("restore peer graph changed during discovery")
	}
	if err = restorePeerConflicts(protected, after.Refs); err != nil {
		return out, err
	}
	for p, id := range protected {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		actual, err := restoreProtectedIdentity(p)
		if err != nil || actual != id {
			return out, fmt.Errorf("restore protected file identity changed")
		}
	}
	absent := 0
	for _, id := range protected {
		if id == "absent" {
			absent++
		}
	}
	raw, _ := json.Marshal(struct {
		Peers     restorePeerSnapshot
		Protected map[string]string
	}{after, protected})
	return RestoreIsolation{Schema: 1, TargetUUID: uuid, PeerDomains: after.Domains, PeerViews: len(after.Views), PeerResources: len(after.Refs), ProtectedFiles: len(protected), AbsentFiles: absent, SnapshotSHA256: digest(raw)}, nil
}

// An uncreated target has no inode to alias. Its canonical parent must exist,
// it must remain absent across discovery, and any peer reference still refuses.
// This permits pre-define abort; source/target byte checks remain caller duties.
func restoreProtectedIdentity(p string) (string, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", fmt.Errorf("invalid protected resource path")
	}
	if _, err := os.Lstat(p); os.IsNotExist(err) {
		parent := filepath.Dir(p)
		resolved, e := filepath.EvalSymlinks(parent)
		if e != nil || resolved != parent {
			return "", fmt.Errorf("unavailable or aliased protected parent")
		}
		st, e := os.Stat(parent)
		if e != nil || !st.IsDir() {
			return "", fmt.Errorf("protected parent is not a directory")
		}
		return "absent", nil
	}
	st, err := regular(p)
	if err != nil {
		return "", err
	}
	id := fileIdentity(st)
	if id == "unavailable" {
		return "", fmt.Errorf("local file identity unavailable")
	}
	return id, nil
}
func restorePeerConflicts(protected map[string]string, refs []restorePeerFile) error {
	for _, r := range refs {
		if id, ok := protected[r.Path]; ok && id != "" {
			return fmt.Errorf("restore file referenced by peer")
		}
		if r.Identity == "absent" {
			continue
		}
		for _, id := range protected {
			if id == r.Identity {
				return fmt.Errorf("restore file inode aliases peer")
			}
		}
	}
	return nil
}
func restorePeerView(ctx context.Context, src Source, uuid, name string) (restorePeerSnapshot, error) {
	var out restorePeerSnapshot
	xmls, err := src.PeerXML()
	if err != nil || len(xmls) > 512 {
		return out, fmt.Errorf("restore peer inventory unavailable or exceeds bound")
	}
	names := map[string]string{}
	domains := map[string]bool{}
	for _, raw := range xmls {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		var root node
		if len(raw) == 0 || len(raw) > 2<<20 || xml.Unmarshal([]byte(raw), &root) != nil || root.Name.Local != "domain" || root.Name.Space != "" || len(root.all("uuid")) != 1 || len(root.all("name")) != 1 || len(root.all("devices")) != 1 {
			return out, fmt.Errorf("invalid restore peer XML")
		}
		id, n := root.one("uuid").text(), root.one("name").text()
		if !restoreUUID(id) || n == "" {
			return out, fmt.Errorf("restore peer identity unavailable")
		}
		if previous := names[id]; previous != "" && previous != n {
			return out, fmt.Errorf("restore peer identity changed")
		}
		names[id] = n
		// Only the exact expected owner is excluded. A same-name foreign UUID blocks.
		if strings.EqualFold(id, uuid) {
			if n != name {
				return out, fmt.Errorf("restore owner name differs")
			}
			out.Views = append(out.Views, raw)
			continue
		}
		if n == name {
			return out, fmt.Errorf("restore target name used by foreign UUID")
		}
		domains[id] = true
		out.Views = append(out.Views, raw)
		if root.has("commandline") {
			return out, fmt.Errorf("unknown peer command-line dependencies")
		}
		if root.has("memoryBacking") {
			return out, fmt.Errorf("unknown peer memory file dependencies")
		}
		devices := root.one("devices")
		if devices.has("filesystem") || devices.has("hostdev") || devices.has("tpm") || devices.has("shmem") || devices.has("smartcard") || root.one("sysinfo").attr("type") == "fwcfg" || root.one("os").has("acpi") {
			return out, fmt.Errorf("unknown peer filesystem/host-device dependencies")
		}
		if len(root.all("os")) > 1 {
			return out, fmt.Errorf("ambiguous peer OS")
		}
		for _, tag := range []string{"loader", "kernel", "initrd", "dtb"} {
			for _, f := range root.one("os").all(tag) {
				if len(f.Children) != 0 || f.text() == "" {
					return out, fmt.Errorf("unknown peer boot dependency")
				}
				if err = appendRestorePeerFile(&out, f.text(), false); err != nil {
					return out, err
				}
			}
		}
		for _, f := range root.all("bootloader") {
			if err = appendRestorePeerFile(&out, f.text(), false); err != nil {
				return out, err
			}
		}
		for _, f := range devices.all("emulator") {
			if err = appendRestorePeerFile(&out, f.text(), false); err != nil {
				return out, err
			}
		}
		for _, rng := range devices.all("rng") {
			if len(rng.all("backend")) != 1 || rng.one("backend").attr("model") != "random" || len(rng.one("backend").Children) != 0 {
				return out, fmt.Errorf("unknown peer RNG dependency")
			}
			path := rng.one("backend").text()
			if path == "/dev/random" || path == "/dev/urandom" {
				st, e := os.Stat(path)
				if e != nil || st.Mode()&os.ModeCharDevice == 0 {
					return out, fmt.Errorf("peer RNG is not a character device")
				}
			} else if err = appendRestorePeerFile(&out, path, false); err != nil {
				return out, err
			}
		}
		for _, tag := range []string{"serial", "console", "channel", "parallel"} {
			for _, dev := range devices.all(tag) {
				if dev.attr("type") == "file" {
					if len(dev.all("source")) != 1 {
						return out, fmt.Errorf("unknown peer character output source")
					}
					f := dev.one("source")
					if len(f.Children) != 0 || f.attr("path") == "" {
						return out, fmt.Errorf("unknown peer character output source")
					}
					if err = appendRestorePeerOutput(&out, f.attr("path")); err != nil {
						return out, err
					}
				}
				for _, log := range dev.all("log") {
					if len(log.Children) != 0 || log.attr("file") == "" {
						return out, fmt.Errorf("unknown peer character log")
					}
					if err = appendRestorePeerOutput(&out, log.attr("file")); err != nil {
						return out, err
					}
				}
			}
		}
		for _, nv := range root.one("os").all("nvram") {
			if len(nv.Children) > 0 || nv.text() == "" || (nv.attr("format") != "" && nv.attr("format") != "raw") || (nv.attr("templateFormat") != "" && nv.attr("templateFormat") != "raw") {
				return out, fmt.Errorf("unknown peer NVRAM source")
			}
			for _, a := range nv.Attrs {
				if a.Name.Space != "" || (a.Name.Local != "template" && a.Name.Local != "templateFormat" && a.Name.Local != "format") {
					return out, fmt.Errorf("unknown peer NVRAM attribute")
				}
			}
			if template := nv.attr("template"); template != "" {
				if err = appendRestorePeerFile(&out, template, false); err != nil {
					return out, err
				}
			}
			if err = appendRestorePeerFile(&out, nv.text(), true); err != nil {
				return out, err
			}
		}
		for _, disk := range devices.all("disk") {
			for _, back := range disk.all("backingStore") {
				if err = restoreDeclaredBacking(&out, back, 0); err != nil {
					return out, err
				}
			}
			if disk.attr("type") != "file" || (disk.attr("device") != "disk" && disk.attr("device") != "cdrom") || len(disk.all("source")) > 1 || len(disk.all("driver")) != 1 || disk.has("shareable") || disk.has("encryption") || disk.has("auth") || disk.has("dataStore") || disk.has("mirror") || disk.has("transient") {
				return out, fmt.Errorf("unknown peer disk graph")
			}
			path, format := disk.one("source").attr("file"), disk.one("driver").attr("type")
			if path == "" && disk.attr("device") == "cdrom" {
				continue
			}
			if path == "" || (format != "qcow2" && format != "raw") || len(disk.one("source").Children) != 0 {
				return out, fmt.Errorf("unknown peer file source")
			}
			chain, err := src.PeerChain(ctx, path, format)
			if err != nil || len(chain) == 0 || len(chain) > 16 {
				return out, fmt.Errorf("peer backing graph unavailable")
			}
			rawGraph, _ := json.Marshal(chain)
			out.Graphs = append(out.Graphs, string(rawGraph))
			next, nextFormat := path, format
			seen := map[string]bool{}
			for j, im := range chain {
				if err := ctx.Err(); err != nil {
					return out, err
				}
				if im.Filename != next || im.Format != nextFormat || im.VirtualSize <= 0 || seen[next] {
					return out, fmt.Errorf("peer backing graph inconsistent")
				}
				seen[next] = true
				if err = appendRestorePeerFile(&out, next, j == 0 && !disk.has("readonly")); err != nil {
					return out, err
				}
				if im.BackingFilename == "" {
					if j != len(chain)-1 {
						return out, fmt.Errorf("peer backing graph has unlinked tail")
					}
					next = ""
					continue
				}
				if im.Format != "qcow2" || strings.Contains(im.BackingFilename, ":") || (im.BackingFormat != "qcow2" && im.BackingFormat != "raw") {
					return out, fmt.Errorf("unknown peer backing dependency")
				}
				next = im.BackingFilename
				if !filepath.IsAbs(next) {
					next = filepath.Join(filepath.Dir(im.Filename), next)
				}
				next = filepath.Clean(next)
				nextFormat = im.BackingFormat
			}
			if next != "" {
				return out, fmt.Errorf("peer backing graph truncated")
			}
		}
	}
	sort.Strings(out.Views)
	sort.Strings(out.Graphs)
	sort.Slice(out.Refs, func(i, j int) bool {
		a, b := out.Refs[i], out.Refs[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Identity != b.Identity {
			return a.Identity < b.Identity
		}
		return !a.Writable && b.Writable
	})
	out.Domains = len(domains)
	return out, nil
}
func appendRestorePeerFile(out *restorePeerSnapshot, path string, writable bool) error {
	return appendRestorePeerResource(out, path, writable, false)
}

func appendRestorePeerOutput(out *restorePeerSnapshot, path string) error {
	// A character output can be created on boot. Keep its canonical path in
	// both inventories so a future output cannot overlap a protected file.
	return appendRestorePeerResource(out, path, true, true)
}

func appendRestorePeerResource(out *restorePeerSnapshot, path string, writable, allowAbsent bool) error {
	if len(out.Refs) >= 4096 {
		return fmt.Errorf("peer resources exceed bound")
	}
	id, err := restoreProtectedIdentity(path)
	if err != nil || id == "absent" && !allowAbsent {
		return fmt.Errorf("peer resource unavailable or symlinked")
	}
	out.Refs = append(out.Refs, restorePeerFile{path, id, writable})
	return nil
}
func restoreUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	nonzero := false
	for j, c := range s {
		if j == 8 || j == 13 || j == 18 || j == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if c >= '1' && c <= '9' || c >= 'a' && c <= 'f' {
			nonzero = true
		} else if c != '0' {
			return false
		}
	}
	return nonzero
}

func restoreDeclaredBacking(out *restorePeerSnapshot, n node, depth int) error {
	if depth >= 16 {
		return fmt.Errorf("declared backing graph exceeds bound")
	}
	if len(n.Children) == 0 && len(n.Attrs) == 0 && n.text() == "" {
		return nil
	}
	if n.attr("type") != "file" || len(n.all("source")) != 1 || len(n.all("format")) != 1 || len(n.all("backingStore")) > 1 {
		return fmt.Errorf("unknown declared peer backing graph")
	}
	if f := n.one("format").attr("type"); f != "raw" && f != "qcow2" {
		return fmt.Errorf("unknown declared backing format")
	}
	if err := appendRestorePeerFile(out, n.one("source").attr("file"), false); err != nil {
		return err
	}
	for _, b := range n.all("backingStore") {
		if err := restoreDeclaredBacking(out, b, depth+1); err != nil {
			return err
		}
	}
	return nil
}
