//go:build cgo && libvirt

package libvirtbackend

import "libvirt.org/go/libvirt"

func (b *Backend) checkMigrationRuntime(text string) error {
	return b.checkMigrationRuntimeMemory(text, b.Conn.GetFreeMemory)
}
func (b *Backend) checkMigrationRuntimeMemory(text string, available func() (uint64, error)) error {
	return checkMigrationRuntime(text, migrationReadinessReader{
		Capabilities: func(emulator, arch, machine, virt string) (string, error) {
			return b.Conn.GetDomainCapabilities(emulator, arch, machine, virt, 0)
		},
		CPU: func(emulator, arch, machine, virt, cpuXML string) (bool, error) {
			result, err := b.Conn.CompareHypervisorCPU(emulator, arch, machine, virt, cpuXML, 0)
			return result == libvirt.CPU_COMPARE_IDENTICAL || result == libvirt.CPU_COMPARE_SUPERSET, err
		},
		FreeMemory: available,
		Peers:      b.ImportPeerXML,
	})
}
func (n *coldDefinitionNode) CheckRuntime(text string) error {
	return n.peer.checkMigrationRuntime(text)
}
func (n *coldUploadNode) CheckRuntime(text string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.node.CheckRuntime(text)
}
