package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ColdMigrateDefinitionObservation struct {
	Present                bool
	Autostart              bool
	AutostartOnce          bool
	UUID, Name, State, XML string
}

// Deliberately no Start/Create/Destroy/Undefine surface.
type ColdMigrateDefinitionNode interface {
	Identity() (ColdMigrateNodeIdentity, error)
	VerifyFile(name string, size int64, sha256 string) error
	CheckNetworks([]ColdMigrateNetworkFact) error
	CheckRuntime(domainXML string) error
	Observe(uuid, name string) (ColdMigrateDefinitionObservation, error)
	DefineOnly(xml string) (string, error)
	Close() error
}

type ColdMigrateDefinitionFactory func(ColdMigrateDestination) (ColdMigrateDefinitionNode, error)
type ColdMigrateDefinitionSourceGuard func(domain.VmRecord, store.MigrationBinding) error

func NewColdMigrateDefinitionSourceGuard(c ColdMigrateNodeConfig, src *importvm.Source, hostUUID func() (string, error), bootGuard func(string) error, networkReaders ...ColdMigrateNetworkReader) ColdMigrateDefinitionSourceGuard {
	return func(vm domain.VmRecord, b store.MigrationBinding) error {
		if src == nil || src.NodeID != b.SourceNode || hostUUID == nil || bootGuard == nil || c.Source.ID != b.SourceNode || c.Source.HostUUID != b.SourceHostUUID {
			return migrationOwnershipError("definition source observer is misbound")
		}
		id, err := hostUUID()
		if err != nil {
			return err
		}
		if id != b.SourceHostUUID {
			return migrationOwnershipError("definition source physical host changed")
		}
		if err := bootGuard(b.LibvirtUUID); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		p, err := importvm.Discover(ctx, *src, b.LibvirtUUID)
		if err != nil {
			return err
		}
		if p.State != "shutoff" {
			return coldMigrateRefuseErr([]string{string(ColdMigrateRefuseSourceNotShutOff)})
		}
		peers, _, err := importvm.PeerResources(ctx, *src, b.LibvirtUUID)
		if err != nil {
			return err
		}
		if err = importvm.Conflicts(p.ResourceRefs(), peers); err != nil {
			return err
		}
		xml, err := src.XML(b.LibvirtUUID)
		if err != nil {
			return err
		}
		plan, err := ColdMigratePlanFromInventory(vm, p, xml)
		if err != nil {
			return err
		}
		var reader ColdMigrateNetworkReader
		if len(networkReaders) > 1 {
			return migrationOwnershipError("ambiguous source network reader")
		}
		if len(networkReaders) == 1 {
			reader = networkReaders[0]
		}
		plan.Networks, err = CollectColdMigrateNetworks(plan.DomainXML, reader)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(plan)
		if err != nil {
			return err
		}
		h := sha256.Sum256(raw)
		if hex.EncodeToString(h[:]) != b.PlanSHA256 {
			return migrationOwnershipError("definition source plan changed")
		}
		return nil
	}
}

// DefinePreparedColdMigration consumes verified destination bytes without
// granting ownership or releasing source. The live migration gate is checked.
func (e *Executor) DefinePreparedColdMigration(opID string, m ColdMigrateTransferManifest) (receipt store.MigrationDefinitionReceipt, err error) {
	return e.definePreparedColdMigration(opID, m, false)
}

func (e *Executor) definePreparedColdMigration(opID string, m ColdMigrateTransferManifest, ownerHeld bool) (receipt store.MigrationDefinitionReceipt, err error) {
	if e.ColdMigrateRuntimeDisabled || e.ColdMigrateNodes == nil || e.ColdMigrateDefinitionFactory == nil || e.ColdMigrateDefinitionSourceGuard == nil {
		return receipt, coldMigrateRefuseErr([]string{string(ColdMigrateRefuseDefineNotCapable)})
	}
	b, err := e.authorizedMigrationBinding(opID)
	if err != nil {
		return receipt, err
	}
	c := e.ColdMigrateNodes
	if err = c.Validate(); err != nil {
		return receipt, err
	}
	if b.SourceNode != c.Source.ID || b.SourceHostUUID != c.Source.HostUUID || b.DestNode != c.Destination.ID || b.DestHostUUID != c.Destination.HostUUID || b.DestRoot != c.Destination.StorageRoot || b.DestPool != c.Destination.StoragePool {
		return receipt, migrationOwnershipError("definition config differs from sealed node binding")
	}
	plan, manifestSHA, paths, err := definitionPlan(b, opID, m)
	if err != nil {
		return receipt, err
	}
	if m.Namespace != "" {
		if abandoned, err := e.Store.MigrationAttemptIsAbandoned(opID, m.Namespace); err != nil {
			return receipt, err
		} else if abandoned {
			return receipt, migrationOwnershipError("abandoned attempt cannot define a destination")
		}
		staged, found, err := e.Store.MigrationStaging(opID)
		if err != nil {
			return receipt, err
		}
		a, _ := json.Marshal(staged.Manifest)
		want, _ := json.Marshal(m)
		if !found || string(a) != string(want) {
			return receipt, migrationOwnershipError("definition manifest is not the journal-sealed attempt")
		}
		verified, err := e.Store.MigrationCopyIsVerified(opID, m.Namespace)
		if err != nil {
			return receipt, err
		}
		if !verified {
			return receipt, migrationOwnershipError("definition attempt has no verified copy receipt")
		}
	}
	xml, refs, err := scopedDefinitionXML(plan, paths, opID, b.PlanSHA256, manifestSHA)
	if err != nil {
		return receipt, err
	}
	if err = validateObservedDefinition(xml, b.Name, b.LibvirtUUID, opID, b.PlanSHA256, manifestSHA, refs); err != nil {
		return receipt, err
	}
	if !ownerHeld {
		e.liveMu.Lock()
		if _, live := e.liveOps[opID]; live {
			e.liveMu.Unlock()
			return receipt, &policy.Error{Code: domain.CodeConflict, Message: "migration owner is still executing"}
		}
		if e.liveOps == nil {
			e.liveOps = map[string]struct{}{}
		}
		e.liveOps[opID] = struct{}{}
		e.liveMu.Unlock()
		defer e.endLive(opID)
	}

	if err = e.Store.CheckMigrationPreparation(opID, b); err != nil {
		return receipt, err
	}
	defer func() {
		if err != nil {
			_, _ = e.Store.BlockMigrationPreparation(opID)
		}
	}()
	vm, err := e.Store.GetVM(b.VmID)
	if err != nil {
		return receipt, err
	}
	if err = e.ColdMigrateDefinitionSourceGuard(vm, b); err != nil {
		return receipt, err
	}
	node, err := e.ColdMigrateDefinitionFactory(c.Destination)
	if err != nil {
		return receipt, &policy.Error{Code: domain.CodeUnknownState, Message: "definition destination unavailable"}
	}
	if node == nil {
		return receipt, fmt.Errorf("definition node missing")
	}
	defer node.Close()
	id, err := node.Identity()
	if err != nil {
		return receipt, err
	}
	if id.ID != b.DestNode || id.HostUUID != b.DestHostUUID || id.HostUUID == b.SourceHostUUID {
		return receipt, migrationOwnershipError("definition destination physical identity mismatched")
	}
	if err = node.CheckNetworks(plan.Networks); err != nil {
		return receipt, err
	}
	if err = node.CheckRuntime(plan.DomainXML); err != nil {
		return receipt, err
	}
	for _, f := range m.Files {
		namespace, err := m.NamespaceKey(opID)
		if err != nil {
			return receipt, err
		}
		name, err := ColdMigrateDestinationObject(b.VmID, namespace, f.Rel)
		if err != nil {
			return receipt, err
		}
		if err = node.VerifyFile(name, f.Size, f.SHA256); err != nil {
			return receipt, err
		}
	}
	// Recheck source/fence after potentially long verification, including replay.
	if err = e.ColdMigrateDefinitionSourceGuard(vm, b); err != nil {
		return receipt, err
	}
	// Runtime/network facts may drift during a long full-byte verification.
	if err = node.CheckNetworks(plan.Networks); err != nil {
		return receipt, err
	}
	if err = node.CheckRuntime(plan.DomainXML); err != nil {
		return receipt, err
	}
	if err = e.Store.CheckMigrationPreparation(opID, b); err != nil {
		return receipt, err
	}
	obs, err := node.Observe(b.LibvirtUUID, b.Name)
	if err != nil {
		return receipt, err
	}
	if obs.Present {
		if err = validateDefinitionObservation(obs, b, opID, manifestSHA, refs); err != nil {
			return receipt, err
		}
	} else {
		uuid, derr := node.DefineOnly(xml)
		if derr != nil {
			return receipt, derr
		}
		if uuid != b.LibvirtUUID {
			return receipt, migrationOwnershipError("defined UUID differs from sealed VM")
		}
		obs, err = node.Observe(b.LibvirtUUID, b.Name)
		if err != nil {
			return receipt, err
		}
		if err = validateDefinitionObservation(obs, b, opID, manifestSHA, refs); err != nil {
			return receipt, err
		}
	}
	receipt = store.MigrationDefinitionReceipt{ManifestSHA256: manifestSHA, DomainSHA256: shaText(obs.XML), UUID: b.LibvirtUUID, HostUUID: id.HostUUID}
	if err = e.Store.RecordMigrationDefinition(opID, b, receipt); err != nil {
		return receipt, err
	}
	return receipt, nil
}

func validateDefinitionObservation(obs ColdMigrateDefinitionObservation, b store.MigrationBinding, opID, manifestSHA string, refs map[string]bool) error {
	if !obs.Present || obs.Autostart || obs.AutostartOnce || obs.UUID != b.LibvirtUUID || obs.Name != b.Name || obs.State != "shutoff" {
		return migrationOwnershipError("destination definition identity/state is not verified off")
	}
	return validateObservedDefinition(obs.XML, b.Name, b.LibvirtUUID, opID, b.PlanSHA256, manifestSHA, refs)
}
