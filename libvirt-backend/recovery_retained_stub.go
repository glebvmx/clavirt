//go:build !cgo || !libvirt

package libvirtbackend

import "fmt"

func openRecoveryRetainedTarget(recoveryRetainedRequest, bool) (recoveryRetainedNode, error) {
	return nil, fmt.Errorf("native retained registration unavailable")
}
