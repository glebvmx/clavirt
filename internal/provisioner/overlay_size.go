package provisioner

import (
	"encoding/json"
	"math"
	"os/exec"
	"strconv"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// GiB is qemu-img's "N G" unit (1024^3). Live 2G overlays were 2147483648 bytes.
const GiB = uint64(1) << 30

// parseQemuVirtualSizeJSON reads qemu-img info --output=json virtual-size.
// Missing/zero/non-integer/overflow → error (fail-closed).
func parseQemuVirtualSizeJSON(raw []byte) (uint64, error) {
	if len(raw) == 0 {
		return 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img info JSON empty",
		}
	}
	var info struct {
		VirtualSize   json.RawMessage   `json:"virtual-size"`
		Format        string            `json:"format"`
		Backing       string            `json:"backing-filename"`
		BackingFormat string            `json:"backing-filename-format"`
		Encrypted     bool              `json:"encrypted"`
		Dirty         bool              `json:"dirty-flag"`
		Snapshots     []json.RawMessage `json:"snapshots"`
		Specific      struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"format-specific"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img info JSON invalid",
			Details: map[string]any{"error": err.Error()},
		}
	}
	if info.Format != "qcow2" || info.Backing != "" || info.BackingFormat != "" || info.Encrypted || info.Dirty || len(info.Snapshots) != 0 {
		return 0, denyUsage("base must be a standalone clean qcow2 without snapshots or encryption", nil)
	}
	for _, key := range []string{"data-file", "encrypt", "corrupt"} {
		if value, ok := info.Specific.Data[key]; ok && string(value) != "false" && string(value) != "null" {
			return 0, denyUsage("unsupported base image dependency", nil)
		}
	}
	if len(info.VirtualSize) == 0 {
		return 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img info JSON missing virtual-size",
		}
	}
	var n json.Number
	if err := json.Unmarshal(info.VirtualSize, &n); err != nil {
		return 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img info virtual-size not a JSON number",
			Details: map[string]any{"error": err.Error()},
		}
	}
	u, err := strconv.ParseUint(n.String(), 10, 64)
	if err != nil {
		return 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img info virtual-size overflow or not an integer",
			Details: map[string]any{"value": n.String(), "error": err.Error()},
		}
	}
	if u == 0 {
		return 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img info virtual-size is zero",
		}
	}
	return u, nil
}

func overlaySizeBytes(sizeGB int) (uint64, error) {
	if sizeGB <= 0 {
		return 0, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "disk_gb must be positive",
			Details: map[string]any{"disk_gb": sizeGB},
		}
	}
	u := uint64(sizeGB)
	if u > math.MaxUint64/GiB {
		return 0, &policy.Error{
			Code:    domain.CodeUsage,
			Message: "disk_gb overflows overlay byte size",
			Details: map[string]any{"disk_gb": sizeGB},
		}
	}
	return u * GiB, nil
}

// AssertOverlayCoversBase refuses overlay virtual size smaller than the base image.
func AssertOverlayCoversBase(sizeGB int, baseVirtual uint64) error {
	want, err := overlaySizeBytes(sizeGB)
	if err != nil {
		return err
	}
	if baseVirtual == 0 {
		return &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "base image virtual-size is zero",
		}
	}
	if want < baseVirtual {
		return &policy.Error{
			Code:    domain.CodeUsage,
			Message: "disk_gb smaller than base image virtual size",
			Details: map[string]any{
				"disk_gb": sizeGB, "overlay_bytes": want, "base_virtual_bytes": baseVirtual,
			},
		}
	}
	return nil
}

func (p *LibvirtDisposable) qemuVirtualSize(path string) (uint64, error) {
	if p.VirtualSize != nil {
		return p.VirtualSize(path)
	}
	qemu, err := exec.LookPath("qemu-img")
	if err != nil {
		return 0, &policy.Error{Code: domain.CodeInternal, Message: "qemu-img not found on PATH"}
	}
	cmd := exec.Command(qemu, "info", "-f", "qcow2", "--output=json", path)
	out, err := cmd.Output()
	if err != nil {
		msg := err.Error()
		if ee, ok := err.(*exec.ExitError); ok {
			if len(ee.Stderr) > 0 {
				msg = trimOut(ee.Stderr)
			} else if len(out) > 0 {
				msg = trimOut(out)
			}
		}
		return 0, &policy.Error{
			Code:    domain.CodeUnknownState,
			Message: "qemu-img info failed",
			Details: map[string]any{"path": path, "error": msg},
		}
	}
	n, err := parseQemuVirtualSizeJSON(out)
	if err != nil {
		if pe, ok := err.(*policy.Error); ok {
			if pe.Details == nil {
				pe.Details = map[string]any{}
			}
			pe.Details["path"] = path
		}
		return 0, err
	}
	return n, nil
}

func (p *LibvirtDisposable) assertOverlayCovers(basePath string, sizeGB int) error {
	vs, err := p.qemuVirtualSize(basePath)
	if err != nil {
		return err
	}
	if err := AssertOverlayCoversBase(sizeGB, vs); err != nil {
		if pe, ok := err.(*policy.Error); ok {
			if pe.Details == nil {
				pe.Details = map[string]any{}
			}
			pe.Details["base"] = basePath
		}
		return err
	}
	return nil
}

// AssertOverlaySize is RO admission: requested overlay must cover the CAS base.
// No overlay write, Stop, or Destroy.
func (p *LibvirtDisposable) AssertOverlaySize(imageDigest string, sizeGB int) error {
	p.defaults()
	base, err := resolveBasePath(p.SSDRoot, imageDigest)
	if err != nil {
		return err
	}
	return p.assertOverlayCovers(base, sizeGB)
}
