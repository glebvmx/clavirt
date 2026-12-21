//go:build linux && (!cgo || !libvirt)

package libvirtbackend

func nativeLiveMigrationCallbacks() (liveMigrationNative, func(LiveMigrationWorkerRequest) error) {
	return nil, nil
}
