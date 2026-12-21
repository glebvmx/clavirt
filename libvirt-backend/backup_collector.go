package libvirtbackend

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
	"golang.org/x/sys/unix"
)

const archiveSchema = "clavirt-imported-vm-backup-v1"

var archiveID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

type backupArchiveSource interface {
	observe(context.Context, domain.VmRecord) (executor.BackupSourceObservation, error)
	download(context.Context, domain.VmRecord, executor.BackupSourceObservation, string, io.Writer) (BackupSourceReadReceipt, error)
}
type workerArchiveSource struct {
	config ColdMigrationWorkerConfig
	node   executor.ColdMigrateDestination
}

func (s workerArchiveSource) observe(ctx context.Context, vm domain.VmRecord) (executor.BackupSourceObservation, error) {
	n := coldWorkerNode{config: s.config, dest: s.node}
	r, err := n.call(ctx, coldWorkerRequest{Method: "backup-source", VM: vm}, nil, false)
	if err != nil {
		return executor.BackupSourceObservation{}, err
	}
	return validateBackupSourceResponse(s.node, vm, r.BackupSource)
}
func (s workerArchiveSource) download(ctx context.Context, vm domain.VmRecord, obs executor.BackupSourceObservation, path string, w io.Writer) (BackupSourceReadReceipt, error) {
	return s.config.DownloadBackupSource(ctx, s.node, vm, obs, path, w)
}

// NewColdBackupCollector is trusted server configuration, never request data.
// archiveHost must be the caller's observed local host identity. The caller
// must grant the VM separately and hold the executor lease. No daemon wiring
// or default collector is enabled here. Source uses the sole-defined-VM profile.
func NewColdBackupCollector(source executor.ColdMigrateDestination, archiveHost executor.ColdMigrateNodeIdentity, root string, worker ColdMigrationWorkerConfig) (executor.ColdBackupCollector, error) {
	t := store.BackupTarget{Schema: 1, NodeID: archiveHost.ID, HostUUID: archiveHost.HostUUID, Root: root}
	if err := source.Validate(); err != nil {
		return nil, err
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if err := worker.Validate(); err != nil {
		return nil, err
	}
	if source.HostUUID == t.HostUUID || source.ID == t.NodeID {
		return nil, fmt.Errorf("archive collector requires a separate pinned source node")
	}
	c := &backupArchiveCollector{node: source, target: t, source: workerArchiveSource{worker, source}, probe: importvm.ProbeImage}
	if _, err := c.Target(context.Background()); err != nil {
		return nil, err
	}
	return c, nil
}

type backupArchiveCollector struct {
	node     executor.ColdMigrateDestination
	local    *LocalBackupSource
	imported *ImportedBackupSource
	target   store.BackupTarget
	source   backupArchiveSource
	probe    func(context.Context, string, string) (importvm.ImageInfo, error)
}

func (c *backupArchiveCollector) Target(ctx context.Context) (store.BackupTarget, error) {
	if err := ctx.Err(); err != nil {
		return store.BackupTarget{}, err
	}
	if err := c.target.Validate(); err != nil {
		return store.BackupTarget{}, err
	}
	f, err := archiveOpenRoot(c.target.Root)
	if err != nil {
		return store.BackupTarget{}, err
	}
	defer f.Close()
	return c.target, nil
}
func (c *backupArchiveCollector) SourceIdentity(ctx context.Context, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
	if err := ctx.Err(); err != nil {
		return executor.ColdMigrateNodeIdentity{}, err
	}
	if err := c.bindSource(vm); err != nil {
		return executor.ColdMigrateNodeIdentity{}, err
	}
	return c.node.ColdMigrateNodeIdentity, nil
}

type archiveObject struct {
	Path        string `json:"path"`
	Role        string `json:"role"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	SourcePath  string `json:"source_path,omitempty"`
	Format      string `json:"format,omitempty"`
	BackingRel  string `json:"backing_rel,omitempty"`
	NetworkName string `json:"network_name,omitempty"`
}
type archiveProof struct {
	Binding     store.BackupBinding              `json:"binding"`
	Target      store.BackupTarget               `json:"target"`
	OperationID string                           `json:"operation_id"`
	CapturedAt  string                           `json:"captured_at"`
	Source      executor.BackupSourceObservation `json:"source"`
	Objects     []archiveObject                  `json:"objects"`
}

func (c *backupArchiveCollector) observe(ctx context.Context, b store.BackupBinding) (executor.BackupSourceObservation, error) {
	if err := b.Validate(); err != nil {
		return executor.BackupSourceObservation{}, err
	}
	if b.HostUUID != c.node.HostUUID {
		return executor.BackupSourceObservation{}, fmt.Errorf("archive source host changed")
	}
	if err := c.bindSource(b.SourceVM); err != nil {
		return executor.BackupSourceObservation{}, err
	}
	o, err := c.source.observe(ctx, b.SourceVM)
	if err != nil {
		return o, err
	}
	return validateBackupSourceResponse(c.node, b.SourceVM, &o)
}
func archiveGuard(ctx context.Context, guard func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if guard == nil {
		return fmt.Errorf("archive requires live lease guard")
	}
	return guard()
}
func (c *backupArchiveCollector) Collect(ctx context.Context, op string, b store.BackupBinding, target store.BackupTarget, guard func() error) (out store.BackupReceipt, err error) {
	if !archiveID.MatchString(op) || target != c.target || c.source == nil || c.probe == nil {
		return out, fmt.Errorf("archive collector configuration/binding missing")
	}
	if err = archiveGuard(ctx, guard); err != nil {
		return out, err
	}
	obs, err := c.observe(ctx, b)
	if err != nil {
		return out, err
	}
	objects, err := archiveLayout(obs)
	if err != nil {
		return out, err
	}
	root, err := archiveOpenRoot(target.Root)
	if err != nil {
		return out, err
	}
	defer root.Close()
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	generation := op + "-" + hex.EncodeToString(nonce[:])
	if err = archiveGuard(ctx, guard); err != nil {
		return out, err
	}
	if err = unix.Mkdirat(int(root.Fd()), generation, 0700); err != nil {
		return out, err
	}
	// Never delete or reuse an incomplete namespace, including after a lost reply.
	dir, err := archiveChild(root, generation, true)
	if err != nil {
		return out, err
	}
	defer dir.Close()
	if err = root.Sync(); err != nil {
		return out, err
	}
	proof := archiveProof{Binding: b, Target: target, OperationID: op, CapturedAt: time.Now().UTC().Format(time.RFC3339), Source: obs, Objects: objects}
	if err = archiveJSON(dir, "CAPTURE-START.json", map[string]any{"schema": 1, "operation_id": op, "binding": b, "target": target, "captured_at": proof.CapturedAt, "metadata_sha256": obs.MetadataSHA256}); err != nil {
		return out, err
	}
	if err = dir.Sync(); err != nil {
		return out, err
	}
	for i := range proof.Objects {
		if err = archiveGuard(ctx, guard); err != nil {
			return out, err
		}
		o := &proof.Objects[i]
		if o.SourcePath == "" {
			text := obs.DomainXML
			if o.Role == "network_xml" {
				for _, n := range obs.Networks {
					if n.Name == o.NetworkName {
						text = n.XML
						break
					}
				}
			}
			o.Bytes = int64(len(text))
			o.SHA256 = archiveHash([]byte(text))
			if err = archiveWrite(dir, o.Path, func(w io.Writer) error { _, e := io.WriteString(w, text); return e }); err != nil {
				return out, err
			}
		} else {
			var got BackupSourceReadReceipt
			err = archiveWrite(dir, o.Path, func(w io.Writer) error {
				var e error
				got, e = c.copySource(ctx, b.SourceVM, obs, *o, w)
				return e
			})
			if err != nil {
				return out, err
			}
			o.SHA256 = got.SHA256
		}
	}
	if err = archiveGuard(ctx, guard); err != nil {
		return out, err
	}
	if err = c.probeObjects(ctx, dir, proof); err != nil {
		return out, err
	}
	fresh, err := c.observe(ctx, b)
	if err != nil {
		return out, err
	}
	if fresh.MetadataSHA256 != obs.MetadataSHA256 {
		return out, fmt.Errorf("source metadata changed during archive capture")
	}
	manifest, digest, err := archiveManifest(proof)
	if err != nil {
		return out, err
	}
	out = store.BackupReceipt{Schema: 1, VMID: b.SourceVM.VmID, SourceNode: b.SourceVM.NodeID, SourceHostUUID: b.HostUUID, SourceVersion: b.SourceVM.Version, Target: target, Generation: generation, ManifestSchema: archiveSchema, ManifestSHA256: digest, MetadataSHA256: obs.MetadataSHA256, ObjectCount: len(objects)}
	for _, o := range proof.Objects {
		if o.Bytes <= 0 || o.Bytes > math.MaxInt64-out.TotalBytes {
			return store.BackupReceipt{}, fmt.Errorf("archive size overflow")
		}
		out.TotalBytes += o.Bytes
	}
	if err = archiveGuard(ctx, guard); err != nil {
		return out, err
	}
	if err = archiveJSON(dir, "OWNERPROOF.json", proof); err != nil {
		return out, err
	}
	if err = archiveWrite(dir, "MANIFEST.json", func(w io.Writer) error { _, e := w.Write(manifest); return e }); err != nil {
		return out, err
	}
	if err = dir.Sync(); err != nil {
		return out, err
	}
	if err = archiveGuard(ctx, guard); err != nil {
		return out, err
	}
	if err = archiveJSON(dir, "COMPLETE.json", out); err != nil {
		return out, err
	}
	if err = dir.Sync(); err != nil {
		return out, err
	}
	if err = root.Sync(); err != nil {
		return out, err
	}
	if err = archiveSamePath(root); err != nil {
		return out, err
	}
	if err = archiveSamePath(dir); err != nil {
		return out, err
	}
	return out, nil
}
func (c *backupArchiveCollector) Revalidate(ctx context.Context, op string, b store.BackupBinding, r store.BackupReceipt, guard func() error) error {
	return c.revalidate(ctx, op, b, r, guard, true)
}

// Local archive proof is reusable for recovery without comparing historical
// capture bytes to the CURRENT owner, which may legitimately have newer writes.
func (c *backupArchiveCollector) revalidate(ctx context.Context, op string, b store.BackupBinding, r store.BackupReceipt, guard func() error, verifyLiveSource bool) error {
	if !archiveID.MatchString(op) || r.Target != c.target || !strings.HasPrefix(r.Generation, op+"-") || filepath.Base(r.Generation) != r.Generation {
		return fmt.Errorf("archive receipt target/generation changed")
	}
	if err := archiveGuard(ctx, guard); err != nil {
		return err
	}
	root, err := archiveOpenRoot(c.target.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := archiveChild(root, r.Generation, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = c.revalidateDirectory(ctx, op, b, r, dir, guard, verifyLiveSource); err != nil {
		return err
	}

	if err = archiveSamePath(root); err != nil {
		return err
	}
	if err = archiveSamePath(dir); err != nil {
		return err
	}
	return archiveGuard(ctx, guard)
}

// Reuses provenance/bytes/graph validation for an explicitly opened copy without
// changing the historical receipt target or reading live source paths.
func (c *backupArchiveCollector) revalidateDirectory(ctx context.Context, op string, b store.BackupBinding, r store.BackupReceipt, dir *os.File, guard func() error, verifyLiveSource bool) error {
	if !archiveID.MatchString(op) || r.Target != c.target || !strings.HasPrefix(r.Generation, op+"-") || filepath.Base(r.Generation) != r.Generation {
		return fmt.Errorf("archive receipt target/generation changed")
	}
	if err := archiveGuard(ctx, guard); err != nil {
		return err
	}
	var err error
	var complete store.BackupReceipt
	if err = archiveReadJSON(dir, "COMPLETE.json", &complete); err != nil {
		return err
	}
	if complete != r {
		return fmt.Errorf("archive complete receipt changed")
	}
	var p archiveProof
	if err = archiveReadJSON(dir, "OWNERPROOF.json", &p); err != nil {
		return err
	}
	actualBinding, _ := json.Marshal(p.Binding)
	expectedBinding, _ := json.Marshal(b)
	if p.OperationID != op || p.Target != r.Target || !bytes.Equal(actualBinding, expectedBinding) || p.Source.MetadataSHA256 != r.MetadataSHA256 || r.Schema != 1 || r.VMID != b.SourceVM.VmID || r.SourceNode != b.SourceVM.NodeID || r.SourceHostUUID != b.HostUUID || r.SourceVersion != b.SourceVM.Version || r.ManifestSchema != archiveSchema {
		return fmt.Errorf("archive provenance changed")
	}
	if _, err = validateBackupSourceResponse(c.node, b.SourceVM, &p.Source); err != nil {
		return err
	}
	objects, err := archiveLayout(p.Source)
	if err != nil {
		return err
	}
	if len(objects) != len(p.Objects) || len(objects) != r.ObjectCount {
		return fmt.Errorf("archive object count changed")
	}
	var total int64
	for i, o := range p.Objects {
		want := objects[i]
		want.SHA256 = o.SHA256
		if want.SourcePath == "" {
			text := p.Source.DomainXML
			if want.Role == "network_xml" {
				text = p.Source.Networks[i-1].XML
			}
			want.Bytes = int64(len(text))
			want.SHA256 = archiveHash([]byte(text))
		}
		if want != o || o.Bytes <= 0 || o.Bytes > math.MaxInt64-total {
			return fmt.Errorf("archive object layout changed")
		}
		total += o.Bytes
		if err = archiveGuard(ctx, guard); err != nil {
			return err
		}
		f, e := archiveChild(dir, o.Path, false)
		if e != nil {
			return e
		}
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(&archiveContextReader{ctx, f}, o.Bytes+1))
		stable := archiveSameFile(dir, o.Path, f)
		f.Close()
		if e != nil {
			return e
		}
		if stable != nil {
			return stable
		}
		if n != o.Bytes || hex.EncodeToString(h.Sum(nil)) != o.SHA256 {
			return fmt.Errorf("archive object bytes changed")
		}
	}
	if total != r.TotalBytes {
		return fmt.Errorf("archive total changed")
	}
	manifest, digest, err := archiveManifest(p)
	if err != nil {
		return err
	}
	if digest != r.ManifestSHA256 {
		return fmt.Errorf("archive manifest digest changed")
	}
	raw, err := archiveRead(dir, "MANIFEST.json")
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, manifest) {
		return fmt.Errorf("archive manifest changed")
	}
	if err = c.probeObjects(ctx, dir, p); err != nil {
		return err
	}
	if verifyLiveSource {
		fresh, err := c.observe(ctx, b)
		if err != nil {
			return err
		}
		if fresh.MetadataSHA256 != r.MetadataSHA256 {
			return fmt.Errorf("archive source changed")
		}
		// Fresh source bytes are checked before journal success, including on resume.
		for _, o := range p.Objects {
			if o.SourcePath == "" {
				continue
			}
			if err = archiveGuard(ctx, guard); err != nil {
				return err
			}
			got, e := c.copySource(ctx, b.SourceVM, fresh, o, io.Discard)
			if e != nil {
				return e
			}
			if got.Size != o.Bytes || got.SHA256 != o.SHA256 {
				return fmt.Errorf("archive no longer matches cold source bytes")
			}
		}
		fresh, err = c.observe(ctx, b)
		if err != nil {
			return err
		}
		if fresh.MetadataSHA256 != r.MetadataSHA256 {
			return fmt.Errorf("source changed during final archive validation")
		}
	}
	if err = archiveSameReadPath(dir); err != nil {
		return err
	}
	return archiveGuard(ctx, guard)
}

func (c *backupArchiveCollector) copySource(ctx context.Context, vm domain.VmRecord, obs executor.BackupSourceObservation, object archiveObject, sink io.Writer) (BackupSourceReadReceipt, error) {
	w := &exactBackupSink{writer: sink, hash: sha256.New(), size: object.Bytes}
	got, err := c.source.download(ctx, vm, obs, object.SourcePath, w)
	if err != nil {
		return BackupSourceReadReceipt{}, err
	}
	actual := BackupSourceReadReceipt{Size: w.count, SHA256: hex.EncodeToString(w.hash.Sum(nil))}
	if actual.Size != object.Bytes || actual != got {
		return BackupSourceReadReceipt{}, fmt.Errorf("archive raw stream/receipt mismatch")
	}
	return actual, nil
}

type archiveContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *archiveContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func archiveLayout(s executor.BackupSourceObservation) ([]archiveObject, error) {
	if !archiveID.MatchString(s.NodeID) || !archiveID.MatchString(s.VMID) || s.DomainXML == "" || len(s.DomainXML) > 4<<20 || len(s.Files) == 0 || len(s.Files) > 128 || len(s.Networks) > 32 {
		return nil, fmt.Errorf("archive source metadata limits/identity")
	}
	out := []archiveObject{{Path: "domain.xml", Role: "domain_xml"}}
	for i, n := range s.Networks {
		if !archiveID.MatchString(n.Name) || n.XML == "" || len(n.XML) > 1<<20 {
			return nil, fmt.Errorf("archive network metadata invalid")
		}
		out = append(out, archiveObject{Path: fmt.Sprintf("network-%d.xml", i), Role: "network_xml", NetworkName: n.Name})
	}
	paths := map[string]string{}
	files := map[string]executor.BackupSourceFile{}
	for i, f := range s.Files {
		if !filepath.IsAbs(f.SourcePath) || filepath.Clean(f.SourcePath) != f.SourcePath || f.SourcePath == "/" || strings.ContainsAny(f.SourcePath, "\\\x00") || paths[f.SourcePath] != "" || f.PhysicalBytes <= 0 || f.PhysicalBytes == math.MaxInt64 || f.CapacityBytes <= 0 || f.Format != "raw" && f.Format != "qcow2" {
			return nil, fmt.Errorf("archive volume metadata invalid")
		}
		paths[f.SourcePath] = fmt.Sprintf("object-%d", i)
		files[f.SourcePath] = f
	}
	for _, f := range s.Files {
		if f.Role != "disk" && f.Role != "data" && f.Role != "backing" && f.Role != "cdrom" && f.Role != "nvram" {
			return nil, fmt.Errorf("archive volume role invalid")
		}
		if (f.Role == "cdrom" || f.Role == "nvram") && f.Format != "raw" {
			return nil, fmt.Errorf("archive CDROM/NVRAM format invalid")
		}
		seen := map[string]bool{f.SourcePath: true}
		for p := f.BackingPath; p != ""; p = files[p].BackingPath {
			next, ok := files[p]
			if !ok || next.Role != "backing" || seen[p] {
				return nil, fmt.Errorf("archive backing closure invalid")
			}
			seen[p] = true
		}
		if f.BackingPath != "" && (f.Format != "qcow2" || f.Role == "nvram" || f.Role == "cdrom") {
			return nil, fmt.Errorf("archive backing on incompatible format")
		}
		out = append(out, archiveObject{Path: paths[f.SourcePath], Role: f.Role, Bytes: f.PhysicalBytes, SourcePath: f.SourcePath, Format: f.Format, BackingRel: paths[f.BackingPath]})
	}
	if err := archiveXMLClosure(s, files); err != nil {
		return nil, err
	}
	return out, nil
}

type archiveXMLBacking struct {
	Source *struct {
		File string `xml:"file,attr"`
	} `xml:"source"`
	Format struct {
		Type string `xml:"type,attr"`
	} `xml:"format"`
	Next *archiveXMLBacking `xml:"backingStore"`
}

func archiveXMLClosure(s executor.BackupSourceObservation, files map[string]executor.BackupSourceFile) error {
	var dom struct {
		XMLName xml.Name `xml:"domain"`
		Name    string   `xml:"name"`
		UUID    string   `xml:"uuid"`
		OS      struct {
			NVRAM *struct {
				Text   string    `xml:",chardata"`
				Source *struct{} `xml:"source"`
			} `xml:"nvram"`
		} `xml:"os"`
		Devices struct {
			Disks []struct {
				Type   string `xml:"type,attr"`
				Device string `xml:"device,attr"`
				Source struct {
					File string `xml:"file,attr"`
				} `xml:"source"`
				Driver struct {
					Type string `xml:"type,attr"`
				} `xml:"driver"`
				Backing *archiveXMLBacking `xml:"backingStore"`
			} `xml:"disk"`
			Interfaces []struct {
				Type   string `xml:"type,attr"`
				Source struct {
					Network string `xml:"network,attr"`
					Bridge  string `xml:"bridge,attr"`
				} `xml:"source"`
			} `xml:"interface"`
			Hostdev    []struct{} `xml:"hostdev"`
			Filesystem []struct{} `xml:"filesystem"`
		} `xml:"devices"`
	}
	if xml.Unmarshal([]byte(s.DomainXML), &dom) != nil || dom.XMLName.Space != "" || dom.UUID != s.UUID || dom.Name != s.Name || len(dom.Devices.Hostdev) > 0 || len(dom.Devices.Filesystem) > 0 {
		return fmt.Errorf("archive domain XML identity/resources invalid")
	}
	reachable := map[string]bool{}
	disks := 0
	for _, d := range dom.Devices.Disks {
		f, ok := files[d.Source.File]
		if !ok || d.Type != "file" || d.Driver.Type != f.Format {
			return fmt.Errorf("archive XML disk differs from source graph")
		}
		if d.Device == "disk" && (f.Role == "disk" || f.Role == "data") {
			disks++
		} else if d.Device != "cdrom" || f.Role != "cdrom" {
			return fmt.Errorf("archive XML disk role invalid")
		}
		current := f
		for b := d.Backing; b != nil && b.Source != nil; b = b.Next {
			next, ok := files[current.BackingPath]
			if !ok || b.Source.File != current.BackingPath || b.Format.Type != "" && b.Format.Type != next.Format {
				return fmt.Errorf("archive explicit XML backing differs from actual graph")
			}
			current = next
		}
		for p := f.SourcePath; p != ""; p = files[p].BackingPath {
			reachable[p] = true
		}
	}
	if n := dom.OS.NVRAM; n != nil {
		f, ok := files[n.Text]
		if !ok || f.Role != "nvram" || n.Source != nil {
			return fmt.Errorf("archive NVRAM XML differs from graph")
		}
		reachable[n.Text] = true
	}
	if disks == 0 || len(reachable) != len(files) {
		return fmt.Errorf("archive has missing/unreferenced disk resources")
	}
	nets := map[string]bool{}
	for _, n := range s.Networks {
		var x struct {
			XMLName xml.Name `xml:"network"`
			Name    string   `xml:"name"`
		}
		if xml.Unmarshal([]byte(n.XML), &x) != nil || x.XMLName.Space != "" || x.Name != n.Name || nets[n.Name] {
			return fmt.Errorf("archive network XML identity invalid")
		}
		nets[n.Name] = true
	}
	used := map[string]bool{}
	for _, nic := range dom.Devices.Interfaces {
		if nic.Type == "bridge" && nic.Source.Bridge != "" && nic.Source.Network == "" {
			matched := ""
			for _, n := range s.Networks {
				name, err := backupBridgeNetwork(nic.Source.Bridge, n.XML)
				if err != nil {
					continue
				}
				if matched != "" || name != n.Name {
					return fmt.Errorf("archive bridge network ambiguous or misbound")
				}
				matched = name
			}
			if matched == "" {
				return fmt.Errorf("archive managed bridge definition missing")
			}
			used[matched] = true
			continue
		}
		if nic.Type != "network" || nic.Source.Bridge != "" || !nets[nic.Source.Network] {
			return fmt.Errorf("archive network XML closure incomplete")
		}
		used[nic.Source.Network] = true
	}
	if len(used) != len(nets) {
		return fmt.Errorf("archive has unreferenced network XML")
	}
	return nil
}
func (c *backupArchiveCollector) probeObjects(ctx context.Context, dir *os.File, p archiveProof) error {
	for _, o := range p.Objects {
		if o.SourcePath == "" {
			continue
		}
		var expected executor.BackupSourceFile
		for _, f := range p.Source.Files {
			if f.SourcePath == o.SourcePath {
				expected = f
				break
			}
		}
		probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		info, err := c.probe(probeCtx, filepath.Join(dir.Name(), o.Path), o.Format)
		cancel()
		if err != nil {
			return err
		}
		if info.Filename != filepath.Join(dir.Name(), o.Path) || info.Format != o.Format || info.VirtualSize != expected.CapacityBytes {
			return fmt.Errorf("archive image metadata differs")
		}
		backing := info.BackingFilename
		if backing != "" && !filepath.IsAbs(backing) {
			backing = filepath.Clean(filepath.Join(filepath.Dir(expected.SourcePath), backing))
		}
		if backing != expected.BackingPath {
			return fmt.Errorf("archive image backing path differs")
		}
		if backing != "" {
			for _, f := range p.Source.Files {
				if f.SourcePath == backing && info.BackingFormat != f.Format {
					return fmt.Errorf("archive backing format differs")
				}
			}
		}
	}
	return nil
}
func archiveSource(p archiveProof) map[string]any {
	v := p.Binding.SourceVM
	return map[string]any{"node_id": v.NodeID, "host_uuid": p.Binding.HostUUID, "vm_id": v.VmID, "libvirt_uuid": v.LibvirtUUID, "version": v.Version, "data_protected": v.DataProtected, "state": "stopped", "observed_state": "shutoff", "persistent": true, "autostart": false, "autostart_once": false, "vm_fence_operation_id": p.OperationID}
}
func archiveManifest(p archiveProof) ([]byte, string, error) {
	objects := make([]map[string]any, 0, len(p.Objects))
	for _, o := range p.Objects {
		raw, _ := json.Marshal(o)
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return nil, "", err
		}
		objects = append(objects, m)
	}
	m := map[string]any{"schema": archiveSchema, "backup_id": p.OperationID, "captured_at": p.CapturedAt, "source": archiveSource(p), "objects": objects}
	raw, err := archiveCanonical(m)
	if err != nil {
		return nil, "", err
	}
	digest := archiveHash(raw)
	m["manifest_sha256"] = digest
	raw, err = archiveCanonical(m)
	return raw, digest, err
}

// Python verifier canonical JSON: sorted keys, compact, ensure_ascii=true,
// without HTML escaping; preserve int64 values through json.Number.
func archiveCanonical(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, r := range strings.TrimSuffix(b.String(), "\n") {
		if r < 128 {
			out.WriteByte(byte(r))
		} else if r <= 0xffff {
			fmt.Fprintf(&out, "\\u%04x", r)
		} else {
			a, z := utf16.EncodeRune(r)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", a, z)
		}
	}
	return out.Bytes(), nil
}
func archiveHash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

// Hold every directory FD; no symlink component or pathname-based writes.
func archiveOpenRoot(path string) (*os.File, error) {
	return archiveOpenPrivateRoot(path, false)
}

// Published restore inputs may be owner-read/execute only. Collector roots and
// writable work/staging roots retain the exact 0700 contract.
func archiveOpenReadRoot(path string) (*os.File, error) {
	return archiveOpenPrivateRoot(path, true)
}
func archiveOpenPrivateRoot(path string, readOnly bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("noncanonical archive root")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		n, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = n
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil || st.Uid != uint32(os.Geteuid()) || (st.Mode&0777 != 0700 && (!readOnly || st.Mode&0777 != 0500)) {
		f.Close()
		return nil, fmt.Errorf("archive root must be private and owned by collector")
	}
	return f, nil
}
func archiveChild(dir *os.File, name string, directory bool) (*os.File, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, "\\\x00") {
		return nil, fmt.Errorf("invalid archive component")
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(int(dir.Fd()), name, flags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name))
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 || !directory && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1) {
		f.Close()
		return nil, fmt.Errorf("archive object not private regular non-aliased file")
	}
	return f, nil
}
func archiveWrite(dir *os.File, name string, write func(io.Writer) error) error {
	if filepath.Base(name) != name || name == "." || name == ".." {
		return fmt.Errorf("invalid archive output")
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = write(f); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return f.Close()
}
func archiveJSON(dir *os.File, name string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > 4<<20 {
		return fmt.Errorf("archive metadata limit exceeded")
	}
	return archiveWrite(dir, name, func(w io.Writer) error { _, e := w.Write(raw); return e })
}
func archiveRead(dir *os.File, name string) ([]byte, error) {
	f, err := archiveChild(dir, name, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 4<<20 {
		return nil, fmt.Errorf("archive metadata limit exceeded")
	}
	if err = archiveSameFile(dir, name, f); err != nil {
		return nil, err
	}
	return raw, nil
}
func archiveReadJSON(dir *os.File, name string, v any) error {
	raw, err := archiveRead(dir, name)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(v); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("archive trailing JSON")
	}
	return nil
}
func archiveSameFile(dir *os.File, name string, f *os.File) error {
	var a, b unix.Stat_t
	if unix.Fstat(int(f.Fd()), &a) != nil || unix.Fstatat(int(dir.Fd()), name, &b, unix.AT_SYMLINK_NOFOLLOW) != nil || !reflect.DeepEqual(a, b) {
		return fmt.Errorf("archive object changed while reading")
	}
	return nil
}
func archiveSamePath(f *os.File) error {
	return archiveSamePrivatePath(f, archiveOpenRoot)
}
func archiveSameReadPath(f *os.File) error {
	return archiveSamePrivatePath(f, archiveOpenReadRoot)
}
func archiveSamePrivatePath(f *os.File, open func(string) (*os.File, error)) error {
	other, err := open(f.Name())
	if err != nil {
		return err
	}
	defer other.Close()
	a, e1 := f.Stat()
	b, e2 := other.Stat()
	if e1 != nil || e2 != nil || !os.SameFile(a, b) {
		return fmt.Errorf("archive namespace moved")
	}
	return nil
}
