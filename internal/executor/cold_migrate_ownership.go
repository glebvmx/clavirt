package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// CommitPreparedColdMigration never starts or deletes either domain. Both remain
// off; the atomic journal transition chooses the destination for later power.
func (e *Executor) CommitPreparedColdMigration(ctx context.Context, opID string) (out store.MigrationOwnershipReceipt, err error) {
	return e.commitPreparedColdMigration(ctx, opID, false)
}

func (e *Executor) commitPreparedColdMigration(ctx context.Context, opID string, ownerHeld bool) (out store.MigrationOwnershipReceipt, err error) {
	if e.ColdMigrateRuntimeDisabled || e.ColdMigrateNodes == nil || e.ColdMigrateDefinitionSourceGuard == nil || e.ImportSource == nil {
		return out, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseTransportRequired)})
	}
	b, err := e.authorizedMigrationBinding(opID)
	if err != nil {
		return out, err
	}
	if prior, found, err := e.Store.MigrationOwnership(opID); err != nil {
		return out, err
	} else if found {
		return prior, nil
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

	if err = e.Store.CheckMigrationPreparation(opID, b); err != nil {
		return out, err
	}
	defer func() {
		if err != nil {
			_, _ = e.Store.BlockMigrationPreparation(opID)
		}
	}()
	ready, found, err := e.Store.MigrationStaging(opID)
	if err != nil {
		return out, err
	}
	if !found {
		return out, migrationOwnershipError("ownership requires journal-sealed staging")
	}
	definition, found, err := e.Store.MigrationDefinition(opID)
	if err != nil {
		return out, err
	}
	if !found {
		return out, migrationOwnershipError("ownership requires observed off definition receipt")
	}
	verified, err := e.Store.MigrationCopyIsVerified(opID, ready.Manifest.Namespace)
	if err != nil {
		return out, err
	}
	if !verified {
		return out, migrationOwnershipError("ownership requires verified selected copy")
	}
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
	p, err := importvm.Discover(ctx, *e.ImportSource, b.LibvirtUUID)
	if err != nil {
		return out, err
	}
	if err = verifyMigrationStaging(ctx, e.GCRoot, opID, b, p, ready); err != nil {
		return out, err
	}
	plan, manifestSHA, paths, err := definitionPlan(b, opID, ready.Manifest)
	if err != nil {
		return out, err
	}
	_, refs, err := scopedDefinitionXML(plan, paths, opID, b.PlanSHA256, manifestSHA)
	if err != nil {
		return out, err
	}
	if manifestSHA != definition.ManifestSHA256 {
		return out, migrationOwnershipError("ownership definition/selected manifest mismatch")
	}
	node, err := e.recoveryNode(b)
	if err != nil {
		return out, err
	}
	defer node.Close()
	observe := func() error {
		obs, err := node.Observe(b.LibvirtUUID, b.Name)
		if err != nil {
			return err
		}
		if err = validateDefinitionObservation(obs, b, opID, manifestSHA, refs); err != nil {
			return err
		}
		if shaText(obs.XML) != definition.DomainSHA256 {
			return migrationOwnershipError("defined XML changed before owner commit")
		}
		return nil
	}
	if err = observe(); err != nil {
		return out, err
	}
	for _, file := range ready.Manifest.Files {
		if err = guard(); err != nil {
			return out, err
		}
		name, err := ColdMigrateDestinationObject(b.VmID, ready.Manifest.Namespace, file.Rel)
		if err != nil {
			return out, err
		}
		if err = node.VerifyFile(name, file.Size, file.SHA256); err != nil {
			return out, err
		}
	}
	// Fresh metadata after full raw verification, before the only owner change.
	if err = guard(); err != nil {
		return out, err
	}
	if err = node.CheckNetworks(plan.Networks); err != nil {
		return out, err
	}
	if err = node.CheckRuntime(plan.DomainXML); err != nil {
		return out, err
	}
	if err = observe(); err != nil {
		return out, err
	}
	proof := store.MigrationCommitProof{Namespace: ready.Manifest.Namespace, Definition: definition, SourceVerified: true, DestinationOff: true}
	return e.Store.CommitMigrationOwnership(opID, b, proof, func(current domain.VmRecord) (domain.VmRecord, error) {
		return migrationDestinationVM(current, b, ready.Manifest, definition, paths)
	})
}

// A logical byte-verified inventory is distinct from a fresh remote filesystem
// discovery. Do not carry source inode/mtime/fingerprint into the destination.
func migrationDestinationVM(source domain.VmRecord, b store.MigrationBinding, m ColdMigrateTransferManifest, definition store.MigrationDefinitionReceipt, paths map[string]string) (domain.VmRecord, error) {
	var vm domain.VmRecord
	raw, err := json.Marshal(source)
	if err != nil {
		return vm, err
	}
	if err = json.Unmarshal(raw, &vm); err != nil {
		return vm, err
	}
	var inv importvm.Preview
	if err = json.Unmarshal(source.ImportedInventory, &inv); err != nil {
		return vm, err
	}
	if inv.NodeID != b.SourceNode || inv.UUID != b.LibvirtUUID {
		return vm, migrationOwnershipError("source resource inventory belongs to another node/UUID")
	}
	sizes := map[string]int64{}
	for _, f := range m.Files {
		sizes[f.Rel] = f.Size
	}
	var plan ColdMigratePlan
	if err = json.Unmarshal(b.Plan, &plan); err != nil {
		return vm, err
	}
	bySource := map[string]ColdMigrateFile{}
	for _, file := range plan.Files {
		bySource[file.SourceAbs] = file
	}
	seen := map[string]bool{}
	for i := range inv.Files {
		file := &inv.Files[i]
		if dest := paths[file.Path]; dest != "" {
			p, ok := bySource[file.Path]
			if !ok || (file.Role != "disk" && file.Role != "backing_dependency" && file.Role != "nvram") {
				return vm, migrationOwnershipError("destination file role mapping invalid")
			}
			seen[file.Path] = true
			file.Path = dest
			file.Size = sizes[p.DestRel]
		} else {
			switch file.Role {
			case "firmware_loader", "firmware_template", "host_emulator":
				file.Size = 0
			default:
				return vm, migrationOwnershipError("source inventory has untransferred resource")
			}
		}
		file.Identity = ""
		file.ModifiedNS = 0
	}
	if len(seen) != len(paths) {
		return vm, migrationOwnershipError("source inventory omits a transferred dependency")
	}
	for i := range inv.Disks {
		chain := inv.Disks[i].Chain
		for j := range chain {
			old := chain[j].Filename
			if paths[old] == "" {
				return vm, migrationOwnershipError("unmapped destination disk dependency")
			}
			chain[j].Filename = paths[old]
			if chain[j].BackingFilename != "" {
				if j+1 >= len(chain) || paths[chain[j+1].Filename] == "" {
					return vm, migrationOwnershipError("unmapped destination backing reference")
				}
				chain[j].BackingFilename = filepath.Base(paths[chain[j+1].Filename])
			}
		}
	}
	inv.SchemaVersion = 2
	inv.MetadataOrigin = "migration_verified_bytes_no_remote_stat"
	inv.NodeID = b.DestNode
	inv.State = "shutoff"
	inv.Fingerprint = ""
	inv.XMLSHA256 = definition.DomainSHA256
	inv.CommitReady = false
	version := b.ExpectedVersion + 1
	inv.ExistingVMID = b.VmID
	inv.ExistingVersion = &version
	vm.ImportedInventory, err = json.Marshal(inv)
	if err != nil {
		return vm, err
	}
	vm.NodeID = b.DestNode
	for i := range vm.Volumes {
		if dest := paths[vm.Volumes[i].Path]; dest != "" {
			vm.Volumes[i].Path = dest
		}
	}
	if len(vm.Volumes) != len(inv.Files) {
		return vm, fmt.Errorf("source volumes/inventory count changed")
	}
	return vm, nil
}
