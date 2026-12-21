package libvirtbackend

import (
	"context"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

func checkSGRebind(ctx context.Context, vm domain.VmRecord, old, current securitygroup.Binding, snapshot func(context.Context, domain.VmRecord) (securitygroup.LinkSnapshot, error), absent func(string) error) error {
	if !sgTapName.MatchString(old.Device) || !sgTapName.MatchString(current.Device) || !old.LinkDown || !current.LinkDown || current.Version <= old.Version || old.Device == current.Device || old.IfIndex == current.IfIndex {
		return fmt.Errorf("distinct old/replacement closed TAP required")
	}
	normalized := old
	normalized.Version, normalized.Device, normalized.IfIndex = current.Version, current.Device, current.IfIndex
	if normalized != current || current.VMID != vm.VmID || current.Version != vm.Version || snapshot == nil || absent == nil {
		return fmt.Errorf("rebind original/native owner differs")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := absent(old.Device); err != nil {
		return err
	}
	a, err := snapshot(ctx, vm)
	if err != nil {
		return err
	}
	if a.Validate() != nil || a.Binding != current || !a.Binding.LinkDown {
		return fmt.Errorf("replacement live/persistent closed native snapshot differs")
	}
	b, err := snapshot(ctx, vm)
	if err != nil || a != b {
		return fmt.Errorf("replacement native snapshot changed")
	}
	if err = absent(old.Device); err != nil {
		return err
	}
	return ctx.Err()
}
