package executor

import (
	"context"
	"io"
)

// ColdMigrateUploadNode creates fresh operation-scoped opaque files. It cannot
// start/define a domain, overwrite an existing artifact or delete one on error.
// The caller must own the durable migration fence and a sealed staged manifest.
// The native factory is wired behind the closed daemon execution gate.
type ColdMigrateUploadNode interface {
	Identity() (ColdMigrateNodeIdentity, error)
	// Success includes full remote raw-byte verification, not stream acceptance.
	UploadFresh(ctx context.Context, vmID, opID string, file ColdMigrateTransferredFile, source io.Reader) error
	Close() error
}

type ColdMigrateCopyNode interface {
	ColdMigrateUploadNode
	VerifyFile(name string, size int64, sha256 string) error
	CheckNetworks([]ColdMigrateNetworkFact) error
	CheckRuntime(domainXML string) error
}
type ColdMigrateCopyFactory func(ColdMigrateDestination) (ColdMigrateCopyNode, error)
