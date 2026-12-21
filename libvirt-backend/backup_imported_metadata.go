package libvirtbackend

import (
	"context"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
)

func probeImportedBackupImage(ctx context.Context, s ImportedBackupSource, expected map[string]string, path, format string, probe func(context.Context, string, string) (importvm.ImageInfo, error)) (importvm.ImageInfo, error) {
	id, ok := expected[path]
	if !ok || (format != "raw" && format != "qcow2") {
		return importvm.ImageInfo{}, fmt.Errorf("image dependency outside adopted capture graph")
	}
	f, before, err := openImportedFile(s, path, id)
	if err != nil {
		return importvm.ImageInfo{}, err
	}
	f.Close()
	im, err := probe(ctx, path, format)
	if err != nil {
		return im, err
	}
	f, after, err := openImportedFile(s, path, id)
	if err != nil {
		return importvm.ImageInfo{}, err
	}
	f.Close()
	bm, bc := importedFileStamp(before)
	am, ac := importedFileStamp(after)
	if before.Size() != after.Size() || bm != am || bc != ac {
		return importvm.ImageInfo{}, fmt.Errorf("imported image changed during metadata probe")
	}
	return im, nil
}

func importedBackupFiles(s ImportedBackupSource, vm domain.VmRecord, p importvm.Preview) (map[string]executor.BackupSourceFile, error) {
	old, err := s.inventory(vm)
	if err != nil {
		return nil, err
	}
	if !p.Supported || p.UUID != old.UUID || p.Name != old.Name || p.NodeID != old.NodeID || p.State != "shutoff" || p.XMLSHA256 != old.XMLSHA256 || p.Firmware != "bios" {
		return nil, fmt.Errorf("fresh imported source differs from adopted definition")
	}
	expected := map[string]importvm.File{}
	for _, f := range old.Files {
		if f.Role != "host_emulator" {
			expected[f.Path] = f
		}
	}
	fresh := map[string]importvm.File{}
	for _, f := range p.Files {
		if f.Role == "host_emulator" {
			continue
		}
		prior, ok := expected[f.Path]
		if !ok || f.Identity != prior.Identity || f.Role != prior.Role || fresh[f.Path].Path != "" {
			return nil, fmt.Errorf("adopted file graph identity or role changed")
		}
		fresh[f.Path] = f
	}
	if len(fresh) != len(expected) {
		return nil, fmt.Errorf("adopted file graph incomplete")
	}
	out := map[string]executor.BackupSourceFile{}
	for _, disk := range p.Disks {
		if disk.Empty || len(disk.Chain) == 0 || (disk.Device != "disk" && disk.Device != "cdrom") || (disk.Device == "cdrom" && !disk.ReadOnly) {
			return nil, fmt.Errorf("unsupported imported disk root")
		}
		for j, im := range disk.Chain {
			f, ok := fresh[im.Filename]
			if !ok || !s.contains(im.Filename) || (im.Format != "qcow2" && im.Format != "raw") || im.VirtualSize <= 0 {
				return nil, fmt.Errorf("imported image outside adopted graph")
			}
			role := "backing"
			if j == 0 {
				role = disk.Device
			}
			if (j == 0 && f.Role != "disk") || (j > 0 && f.Role != "backing_dependency") || (role == "cdrom" && im.Format != "raw") {
				return nil, fmt.Errorf("imported image role differs")
			}
			back := ""
			if j+1 < len(disk.Chain) {
				back = disk.Chain[j+1].Filename
				if im.Format != "qcow2" || im.BackingFilename != back || im.BackingFormat != disk.Chain[j+1].Format {
					return nil, fmt.Errorf("imported backing graph ambiguous or relative")
				}
			} else if im.BackingFilename != "" {
				return nil, fmt.Errorf("imported backing graph truncated")
			}
			meta, err := importedFileMetadata(s, im.Filename, f.Identity, role, im.Format, back, im.VirtualSize)
			if err != nil {
				return nil, err
			}
			if prior, ok := out[im.Filename]; ok && prior != meta {
				return nil, fmt.Errorf("imported files have incompatible aliases")
			}
			out[im.Filename] = meta
		}
	}
	if len(out) != len(fresh) || len(out) > 128 {
		return nil, fmt.Errorf("imported capture closure incomplete")
	}
	return out, nil
}
