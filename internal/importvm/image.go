package importvm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
)

type ImageInfo struct {
	Filename        string `json:"filename"`
	Format          string `json:"format"`
	VirtualSize     int64  `json:"virtual_size_bytes"`
	BackingFilename string `json:"backing_filename,omitempty"`
	BackingFormat   string `json:"backing_format,omitempty"`
}

type cappedOutput struct{ bytes.Buffer }

func (w *cappedOutput) Write(b []byte) (int, error) {
	if w.Len()+len(b) > 1<<20 {
		return 0, io.ErrShortBuffer
	}
	return w.Buffer.Write(b)
}

// ProbeImage reads ONE explicitly formatted local image. It does not use -U,
// auto-detect formats, or ask qemu-img to follow an unvalidated backing chain.
// See https://www.qemu.org/docs/master/tools/qemu-img.html#cmdoption-qemu-img-info
func ProbeImage(ctx context.Context, path, format string) (ImageInfo, error) {
	return probeImage(ctx, path, format, false)
}
func probeImage(ctx context.Context, path, format string, shared bool) (ImageInfo, error) {
	if format != "qcow2" && format != "raw" {
		return ImageInfo{}, fmt.Errorf("unsupported image format")
	}
	if _, err := regular(path); err != nil {
		return ImageInfo{}, err
	}
	args := []string{"info", "--output=json", "-f", format}
	if shared {
		args = append(args, "-U")
	}
	args = append(args, path)
	cmd := exec.CommandContext(ctx, "qemu-img", args...)
	var out cappedOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return ImageInfo{}, fmt.Errorf("image metadata probe failed")
	}
	return decodeImageMode(out.Bytes(), path, format, shared)
}
func decodeImage(b []byte, path, format string) (ImageInfo, error) {
	return decodeImageMode(b, path, format, false)
}
func decodeImageMode(b []byte, path, format string, allowDirty bool) (ImageInfo, error) {
	var wire struct {
		Filename        string            `json:"filename"`
		Format          string            `json:"format"`
		VirtualSize     int64             `json:"virtual-size"`
		BackingFilename string            `json:"backing-filename"`
		BackingFormat   string            `json:"backing-filename-format"`
		Encrypted       bool              `json:"encrypted"`
		Dirty           bool              `json:"dirty-flag"`
		Snapshots       []json.RawMessage `json:"snapshots"`
		Specific        struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"format-specific"`
	}
	if err := json.Unmarshal(b, &wire); err != nil {
		return ImageInfo{}, fmt.Errorf("invalid image metadata")
	}
	if wire.Filename != path || wire.Format != format || wire.VirtualSize <= 0 || wire.Encrypted || (wire.Dirty && !allowDirty) || len(wire.Snapshots) > 0 {
		return ImageInfo{}, fmt.Errorf("unsupported image metadata")
	}
	for _, key := range []string{"data-file", "encrypt", "corrupt"} {
		if value, ok := wire.Specific.Data[key]; ok && string(value) != "false" && string(value) != "null" {
			return ImageInfo{}, fmt.Errorf("unsupported image dependency")
		}
	}
	return ImageInfo{Filename: wire.Filename, Format: wire.Format, VirtualSize: wire.VirtualSize, BackingFilename: wire.BackingFilename, BackingFormat: wire.BackingFormat}, nil
}
func inspectChain(ctx context.Context, probe func(context.Context, string, string) (ImageInfo, error), path, format string) ([]ImageInfo, error) {
	var out []ImageInfo
	seen := map[string]bool{}
	for len(out) < 16 {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("discovery timeout")
		}
		if seen[path] {
			return nil, fmt.Errorf("backing cycle")
		}
		seen[path] = true
		if format != "raw" && format != "qcow2" {
			return nil, fmt.Errorf("unsupported backing format")
		}
		if _, err := regular(path); err != nil {
			return nil, err
		}
		im, err := probe(ctx, path, format)
		if err != nil {
			return nil, err
		}
		if im.Filename != path || im.Format != format || im.VirtualSize <= 0 {
			return nil, fmt.Errorf("image identity mismatch")
		}
		out = append(out, im)
		if im.BackingFilename == "" {
			return out, nil
		}
		if format == "raw" || strings.Contains(im.BackingFilename, ":") {
			return nil, fmt.Errorf("unsupported backing reference")
		}
		next := im.BackingFilename
		if !filepath.IsAbs(next) {
			next = filepath.Join(filepath.Dir(path), next)
		}
		path = filepath.Clean(next)
		format = im.BackingFormat
	}
	return nil, fmt.Errorf("backing chain exceeds discovery limit")
}

// ProbePeerChain uses the existing read-only force-share convention only for
// foreign running guests. Target discovery still refuses shared-mode reads.
func ProbePeerChain(ctx context.Context, path, format string) ([]ImageInfo, error) {
	return inspectChain(ctx, func(ctx context.Context, p, f string) (ImageInfo, error) { return probeImage(ctx, p, f, true) }, path, format)
}
