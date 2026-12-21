//go:build !cgo || !libvirt

package libvirtbackend

import "fmt"

func openLocalRestoreNode(LocalBackupSource) (localRestoreNativeNode, error) {
	return nil, fmt.Errorf("local restore requires native libvirt")
}
