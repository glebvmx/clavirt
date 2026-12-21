//go:build !cgo || !libvirt

package libvirtbackend

import "fmt"

func openRecoveryLocalResolver(recoveryResolutionRequest) (recoveryNativeResolverNode, error) {
	return nil, fmt.Errorf("native recovery resolver unavailable")
}
