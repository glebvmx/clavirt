package domain

// BridgePortIntent binds the effect to the original generation and prior port.
type BridgePortIntent struct {
	UUID       string `json:"uuid"`
	Generation string `json:"generation"`
	Before     string `json:"before"`
	After      string `json:"after"`
}

func (p BridgePortIntent) Matches(vm VmRecord) bool {
	return p.UUID != "" && p.UUID == vm.LibvirtUUID &&
		p.Generation != "" && p.Generation == vm.ActiveGenerationID &&
		p.Before != p.After && p.Before == vm.BridgePortHash &&
		vm.State == VmStopped && vm.DataProtected
}
