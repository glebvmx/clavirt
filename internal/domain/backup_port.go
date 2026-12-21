package domain

const BackupFilePort = "org.clavirt.file-transfer.0"

type BackupPortState struct {
	Live       bool
	Persistent bool
}

func (s BackupPortState) Matches(present bool) bool {
	return s.Live == present && s.Persistent == present
}

type BackupPortIntent struct {
	UUID       string `json:"uuid"`
	Generation string `json:"generation"`
	Before     bool   `json:"before"`
	Present    bool   `json:"present"`
}

func (p BackupPortIntent) Matches(vm VmRecord) bool {
	return p.UUID != "" && p.UUID == vm.LibvirtUUID &&
		p.Generation != "" && p.Generation == vm.ActiveGenerationID &&
		vm.State == VmActive && vm.DataProtected && !vm.RetainDataRetirement
}
