package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// CopyPreparedColdMigration leaves source fenced and stopped. It cannot define,
// start, delete, rotate uncertain attempts or commit ownership. The daemon gate
// remains closed until complete recovery/cutover composition is qualified.
func (e *Executor) CopyPreparedColdMigration(ctx context.Context, opID string) (out ColdMigrateTransferManifest, err error) {
	return e.copyPreparedColdMigration(ctx, opID, false)
}

func (e *Executor) copyPreparedColdMigration(ctx context.Context, opID string, ownerHeld bool) (out ColdMigrateTransferManifest, err error) {
	if e.ColdMigrateRuntimeDisabled || e.ColdMigrateNodes == nil || e.ColdMigrateCopyFactory == nil {
		return out, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseTransportRequired)})
	}
	b, err := e.authorizedMigrationBinding(opID)
	if err != nil {
		return out, err
	}
	if !ownerHeld {
		e.liveMu.Lock()
		if _, live := e.liveOps[opID]; live {
			e.liveMu.Unlock()
			return out, &policy.Error{Code: domain.CodeConflict, Message: "migration owner is still executing"}
		}
		if e.liveOps == nil {
			e.liveOps = map[string]struct{}{}
		}
		e.liveOps[opID] = struct{}{}
		e.liveMu.Unlock()
		defer e.endLive(opID)
	}

	ready, err := e.stagePreparedColdMigration(ctx, opID, true)
	if err != nil {
		return out, err
	}
	if err = e.Store.CheckMigrationPreparation(opID, b); err != nil {
		return out, err
	}
	defer func() {
		if err != nil {
			_, _ = e.Store.BlockMigrationPreparation(opID)
		}
	}()
	vm, err := e.Store.GetVM(b.VmID)
	if err != nil {
		return out, err
	}
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.Store.CheckMigrationPreparation(opID, b); err != nil {
			return err
		}
		return e.ColdMigrateDefinitionSourceGuard(vm, b)
	}
	if err = guard(); err != nil {
		return out, err
	}
	node, err := e.ColdMigrateCopyFactory(e.ColdMigrateNodes.Destination)
	if err != nil {
		return out, &policy.Error{Code: domain.CodeUnknownState, Message: "copy destination unavailable"}
	}
	if node == nil {
		return out, fmt.Errorf("copy destination missing")
	}
	defer node.Close()
	id, err := node.Identity()
	if err != nil {
		return out, err
	}
	if id.ID != b.DestNode || id.HostUUID != b.DestHostUUID || id.HostUUID == b.SourceHostUUID {
		return out, migrationOwnershipError("copy destination physical identity mismatched")
	}
	var plan ColdMigratePlan
	if err = json.Unmarshal(b.Plan, &plan); err != nil {
		return out, err
	}
	if err = node.CheckNetworks(plan.Networks); err != nil {
		return out, err
	}
	if err = node.CheckRuntime(plan.DomainXML); err != nil {
		return out, err
	}
	out = ready.Manifest
	for _, file := range out.Files {
		if err = guard(); err != nil {
			return out, err
		}
		progress, err := e.Store.MigrationUpload(opID, out.Namespace, file.Rel)
		if err != nil {
			return out, err
		}
		name, err := ColdMigrateDestinationObject(b.VmID, out.Namespace, file.Rel)
		if err != nil {
			return out, err
		}
		if progress.Verified {
			if err = node.VerifyFile(name, file.Size, file.SHA256); err != nil {
				return out, err
			}
			continue
		}
		if progress.Started {
			return out, &policy.Error{Code: domain.CodeUnknownState, Message: "unverified upload intent requires attempt recovery"}
		}
		fresh, err := e.Store.BeginMigrationUpload(opID, b, out.Namespace, file.Rel)
		if err != nil {
			return out, err
		}
		if !fresh {
			return out, &policy.Error{Code: domain.CodeConflict, Message: "upload intent already owns object"}
		}
		if err = guard(); err != nil {
			return out, err
		}
		f, err := openMigrationPath(filepath.Join(ready.Directory, name), false)
		if err != nil {
			return out, err
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return out, err
		}
		if err = privateStagingFile(st, false); err != nil {
			_ = f.Close()
			return out, err
		}
		if st.Size() != file.Size {
			_ = f.Close()
			return out, migrationOwnershipError("staging size changed before upload")
		}
		err = node.UploadFresh(ctx, b.VmID, out.Namespace, file, migrationContextReader{ctx, f})
		cerr := f.Close()
		if err != nil {
			return out, err
		}
		if cerr != nil {
			return out, cerr
		}
		if err = guard(); err != nil {
			return out, err
		}
		if err = e.Store.RecordMigrationUploadVerified(opID, b, out.Namespace, file.Rel); err != nil {
			return out, err
		}
	}
	if err = guard(); err != nil {
		return out, err
	}
	err = e.Store.RecordMigrationCopyVerified(opID, b, out.Namespace)
	return out, err
}
