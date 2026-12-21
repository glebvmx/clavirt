package executor

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"regexp"

	"github.com/glebvmx/clavirt/internal/domain"
)

var liveDestinationDiskName = regexp.MustCompile(`^clavirt-live-[0-9a-f]{64}\.qcow2$`)

// BuildLiveMigrationDestinationXML changes only the inspected profile's single
// disk source. It neither creates/claims a disk nor qualifies native execution.
// Source XML remains private; callers must not expose either XML through API.
func BuildLiveMigrationDestinationXML(text string, vm domain.VmRecord, root, path string) (string, error) {
	abi, err := InspectLiveMigrationSourceABI(text, vm)
	if err != nil {
		return "", err
	}
	if root != "/platform" || filepath.Clean(path) != path || filepath.Dir(path) != root || !liveDestinationDiskName.MatchString(filepath.Base(path)) || path == abi.DiskPath {
		return "", fmt.Errorf("destination disk outside bounded fresh namespace")
	}
	for _, v := range vm.Volumes {
		if v.Path == path {
			return "", fmt.Errorf("destination overlaps retained source DATA")
		}
	}
	tree, err := parseLiveABI(text)
	if err != nil {
		return "", err
	}
	source := tree.child("devices").child("disk").child("source")
	source.Attrs = []xml.Attr{{Name: xml.Name{Local: "file"}, Value: path}}
	var out bytes.Buffer
	encoder := xml.NewEncoder(&out)
	var emit func(*liveABINode) error
	emit = func(n *liveABINode) error {
		start := xml.StartElement{Name: n.Name, Attr: n.Attrs}
		if err := encoder.EncodeToken(start); err != nil {
			return err
		}
		if n.Text != "" {
			if err := encoder.EncodeToken(xml.CharData(n.Text)); err != nil {
				return err
			}
		}
		for _, c := range n.Children {
			if err := emit(c); err != nil {
				return err
			}
		}
		return encoder.EncodeToken(start.End())
	}
	if err = emit(tree); err != nil {
		return "", err
	}
	if err = encoder.Flush(); err != nil {
		return "", err
	}
	// Reinspect with an independent VM copy; keep the actual source inventory and
	// retained backing volumes untouched. Unknown resources never pass this path.
	target := vm
	target.Volumes = append([]domain.Volume(nil), vm.Volumes...)
	for i := range target.Volumes {
		if target.Volumes[i].Path == abi.DiskPath {
			target.Volumes[i].Path = path
		}
	}
	if _, err = InspectLiveMigrationSourceABI(out.String(), target); err != nil {
		return "", err
	}
	return out.String(), nil
}
