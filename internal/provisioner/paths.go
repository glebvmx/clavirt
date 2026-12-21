package provisioner

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// Layout (immutable per generation; DATA stable):
//
//	{ssd}/{name}/generations/{genID}/os.qcow2
//	{ssd}/{name}/generations/{genID}/seed.iso
//	{ssd}/{name}/data/{dataName}.qcow2
func (p *LibvirtDisposable) workRoot() string {
	if p.OverlayRoot != "" {
		return p.OverlayRoot
	}
	return p.SSDRoot
}

func (p *LibvirtDisposable) vmRoot(name string) string {
	return filepath.Join(p.workRoot(), name)
}

func (p *LibvirtDisposable) genDir(name, genID string) string {
	return filepath.Join(p.vmRoot(name), "generations", genID)
}

func (p *LibvirtDisposable) osPath(name, genID string) string {
	return filepath.Join(p.genDir(name, genID), "os.qcow2")
}

func (p *LibvirtDisposable) seedPathGen(name, genID string) string {
	return filepath.Join(p.genDir(name, genID), "seed.iso")
}

func (p *LibvirtDisposable) dataPath(name, dataName string) string {
	return filepath.Join(p.vmRoot(name), "data", dataName+".qcow2")
}

func (p *LibvirtDisposable) serialLogPath(name string) string {
	return filepath.Join(p.vmRoot(name), "serial.log")
}

// containPath resolves abs path under workRoot (SSDRoot or lab OverlayRoot)
// with symlink denial on every component.
func (p *LibvirtDisposable) containPath(candidate string) (string, error) {
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	roots := []string{p.workRoot()}
	if p.OverlayRoot != "" && p.SSDRoot != "" {
		roots = append(roots, p.SSDRoot)
	}
	var lastDeny error
	for _, r := range roots {
		root, err := filepath.Abs(r)
		if err != nil {
			return "", err
		}
		rel, err := filepath.Rel(root, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			lastDeny = &policy.Error{
				Code: domain.CodePolicyDeny, Message: "path escapes ssd root",
				Details: map[string]any{"path": candidate, "root": root},
			}
			continue
		}
		cur := root
		if err := denySymlink(cur); err != nil {
			return "", err
		}
		if rel != "." {
			parts := strings.Split(rel, string(filepath.Separator))
			for _, part := range parts {
				cur = filepath.Join(cur, part)
				st, err := os.Lstat(cur)
				if err != nil {
					if os.IsNotExist(err) {
						break
					}
					return "", err
				}
				if st.Mode()&os.ModeSymlink != 0 {
					return "", &policy.Error{
						Code: domain.CodePolicyDeny, Message: "symlink denied in provision path",
						Details: map[string]any{"path": cur},
					}
				}
			}
		}
		return abs, nil
	}
	if lastDeny != nil {
		return "", lastDeny
	}
	return "", &policy.Error{Code: domain.CodePolicyDeny, Message: "path escapes ssd root"}
}

func denySymlink(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return &policy.Error{
			Code: domain.CodePolicyDeny, Message: "symlink denied in provision path",
			Details: map[string]any{"path": path},
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
