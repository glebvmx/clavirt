package executor

type BackupSourceFile struct {
	Identity      string `json:"identity,omitempty"` // adopted-file profile: local device:inode
	SourcePath    string `json:"source_path"`
	Role          string `json:"role"`
	Format        string `json:"format"`
	PhysicalBytes int64  `json:"physical_bytes"`
	CapacityBytes int64  `json:"capacity_bytes"`
	Modified      string `json:"modified"`
	Changed       string `json:"changed"`
	BackingPath   string `json:"backing_path,omitempty"`
}
type BackupSourceNetwork struct {
	Name string `json:"name"`
	XML  string `json:"xml"`
}

// BackupSourceObservation is metadata, not a frozen image or permission to copy.
// A collector must hold the VM operation fence, recheck the journal tuple and
// establish byte/image-chain consistency before sealing a backup generation.
type BackupSourceObservation struct {
	NodeID         string                `json:"node_id"`
	HostUUID       string                `json:"host_uuid"`
	VMID           string                `json:"vm_id"`
	UUID           string                `json:"uuid"`
	Name           string                `json:"name"`
	Version        int                   `json:"version"`
	DataProtected  bool                  `json:"data_protected"`
	State          string                `json:"state"`
	Persistent     bool                  `json:"persistent"`
	Autostart      bool                  `json:"autostart"`
	AutostartOnce  bool                  `json:"autostart_once"`
	DomainXML      string                `json:"domain_xml"`
	Files          []BackupSourceFile    `json:"files"`
	Networks       []BackupSourceNetwork `json:"networks"`
	MetadataSHA256 string                `json:"metadata_sha256"`
	CopyReady      bool                  `json:"copy_ready"` // always false for this observation
}
