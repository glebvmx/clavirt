package provisioner

import (
	"flag"
	"fmt"
	"path/filepath"
)

const DefaultStorageRoot = "/platform"
const DefaultDRRoot = "/platform-dr"

// RegisterStorageRootFlags keeps existing explicit deployments compatible while
// giving all new nodes a medium-independent storage root and flag name.
func RegisterStorageRootFlags(fs *flag.FlagSet) *string {
	root := fs.String("storage-root", DefaultStorageRoot, "platform CAS/VM storage root")
	fs.StringVar(root, "ssd-root", DefaultStorageRoot, "deprecated alias for --storage-root")
	return root
}

func ValidateStorageRootFlags(fs *flag.FlagSet) error {
	n := 0
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "storage-root" || f.Name == "ssd-root" {
			n++
		}
	})
	if n > 1 {
		return fmt.Errorf("use only one of --storage-root and --ssd-root")
	}
	root := fs.Lookup("storage-root").Value.String()
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) == "/" {
		return fmt.Errorf("storage root must be an absolute non-root directory")
	}
	return nil
}
