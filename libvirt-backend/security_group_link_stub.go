//go:build linux && (!cgo || !libvirt)

package libvirtbackend

import (
	"fmt"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

func openSGLinkNative(securitygroup.ServerProfile) (sgLinkNative, error) {
	return nil, fmt.Errorf("native libvirt link capability unavailable")
}

func openSGLinkColdNative(securitygroup.ServerProfile, securitygroup.LinkColdProfile) (sgLinkColdNative, error) {
	return nil, fmt.Errorf("native libvirt cold containment unavailable")
}
