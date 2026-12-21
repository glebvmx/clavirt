//go:build !cgo || !libvirt

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/importvm"
)

func runNativeCopy(CopyProfile, string, string) (importvm.Preview, error) {
	return importvm.Preview{}, fmt.Errorf("native configured copy requires libvirt")
}
