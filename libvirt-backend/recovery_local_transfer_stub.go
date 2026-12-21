//go:build !cgo || !libvirt

package libvirtbackend

import "fmt"

func openRecoveryLocalTransfer(recoveryNativeRequest) (recoveryNativeTransferNode, error) {
	return nil, fmt.Errorf("recovery local target requires native libvirt")
}
