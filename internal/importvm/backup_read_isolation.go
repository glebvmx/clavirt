package importvm

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
)

// BackupReadIsolation permits shared READ-ONLY references during capture only.
// It grants no write, restore, lifecycle or publication capability. The caller
// must prove cold current ownership, fence and exact bytes around every read.
type BackupReadIsolation struct {
	Schema              int    `json:"schema"`
	PeerDomains         int    `json:"peer_domains"`
	ProtectedFiles      int    `json:"protected_files"`
	SharedReadOnlyFiles int    `json:"shared_read_only_files"`
	SnapshotSHA256      string `json:"snapshot_sha256"`
}

type backupReadFile struct {
	Identity string
	Writable bool
}

// CheckBackupReadIsolation uses the same fail-closed full persistent/live peer
// discovery as restore, with a separate conflict rule: either writable endpoint
// makes a path/inode overlap unsafe. Restore's stricter rule is unchanged.
func CheckBackupReadIsolation(ctx context.Context, source Source, uuid, name string, refs []ResourceRef) (BackupReadIsolation, error) {
	var out BackupReadIsolation
	if !restoreUUID(uuid) || name == "" || len(refs) == 0 || len(refs) > 128 || source.PeerXML == nil || source.PeerChain == nil {
		return out, fmt.Errorf("backup read isolation binding/readers absent")
	}
	protected := map[string]backupReadFile{}
	identities := map[string]bool{}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		st, err := regular(ref.Path)
		if err != nil {
			return out, fmt.Errorf("backup read resource unavailable or aliased")
		}
		id := fileIdentity(st)
		if id == "unavailable" || identities[id] {
			return out, fmt.Errorf("backup read protected files alias or identity unknown")
		}
		identities[id] = true
		protected[ref.Path] = backupReadFile{id, ref.Writable}
	}
	check := func(peer restorePeerSnapshot) (int, error) {
		shared := map[string]bool{}
		for path, f := range protected {
			for _, r := range peer.Refs {
				if path != r.Path && f.Identity != r.Identity {
					continue
				}
				if f.Writable || r.Writable {
					return 0, fmt.Errorf("backup read resource overlaps writable peer reference")
				}
				shared[path] = true
			}
		}
		return len(shared), nil
	}
	before, err := restorePeerView(ctx, source, uuid, name)
	if err != nil {
		return out, err
	}
	if _, err = check(before); err != nil {
		return out, err
	}
	after, err := restorePeerView(ctx, source, uuid, name)
	if err != nil {
		return out, err
	}
	if !reflect.DeepEqual(before, after) {
		return out, fmt.Errorf("backup read peer graph changed during discovery")
	}
	shared, err := check(after)
	if err != nil {
		return out, err
	}
	for path, f := range protected {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		st, err := regular(path)
		if err != nil || fileIdentity(st) != f.Identity {
			return out, fmt.Errorf("backup read resource identity changed")
		}
	}
	raw, _ := json.Marshal(struct {
		Peers     restorePeerSnapshot
		Protected map[string]backupReadFile
	}{after, protected})
	return BackupReadIsolation{Schema: 1, PeerDomains: after.Domains, ProtectedFiles: len(protected), SharedReadOnlyFiles: shared, SnapshotSHA256: digest(raw)}, nil
}
