package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

// ColdBackupAbortObservation derives a server-only proof from the persistent
// definition observer (native GetImportXML requires IsPersistent). No image
// probing, raw reads or archive access is needed to abandon capture.
func ColdBackupAbortObservation(b store.BackupBinding, id ColdMigrateNodeIdentity, o ColdMigrateDefinitionObservation) (store.BackupAbortProof, error) {
	var dom struct {
		XMLName xml.Name `xml:"domain"`
		UUID    string   `xml:"uuid"`
		Name    string   `xml:"name"`
	}
	if !o.Present || len(o.XML) == 0 || len(o.XML) > 4<<20 || xml.Unmarshal([]byte(o.XML), &dom) != nil || dom.XMLName.Space != "" || dom.UUID != o.UUID || dom.Name != o.Name {
		return store.BackupAbortProof{}, migrationOwnershipError("backup abort source definition missing/misbound")
	}
	sum := sha256.Sum256([]byte(o.XML))
	p := store.BackupAbortProof{Schema: 1, NodeID: id.ID, HostUUID: id.HostUUID, VMID: b.SourceVM.VmID, UUID: o.UUID, Name: o.Name, Version: b.SourceVM.Version, State: o.State, Persistent: true, Autostart: o.Autostart, AutostartOnce: o.AutostartOnce, XMLSHA256: hex.EncodeToString(sum[:])}
	return p, p.Validate(b)
}
func (e *Executor) AbortColdBackup(ctx context.Context, spec ColdBackupSpec) (result ColdBackupResult, err error) {
	if err = e.authorizeColdBackup(""); err != nil {
		return result, err
	}
	if spec.VMID == "" || spec.ExpectedVersion < 1 || spec.IdempotencyKey == "" {
		return result, &policy.Error{Code: domain.CodeUsage, Message: "backup abort original VM/version/key required"}
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	op, err := e.Store.GetOperationByClientToken(spec.IdempotencyKey)
	if err != nil {
		return result, err
	}
	result.Operation = op
	if err = store.MatchExistingClientToken(op, domain.OpBackup, spec.VMID, backupIntent(spec)); err != nil {
		return result, err
	}
	b, err := e.Store.BackupBinding(op.OperationID)
	if err != nil {
		return result, err
	}
	if err = e.authorizeColdBackup(b.SourceVM.LibvirtUUID); err != nil {
		return result, err
	}
	if op.Status == domain.OpResolved && op.Stage == store.BackupAborted {
		result.Operation, err = e.Store.AbortColdBackup(op.OperationID, b, store.BackupAbortProof{})
		return result, err
	}
	if op.Status != domain.OpBlocked || op.Stage != store.BackupSourceClaimed {
		return result, &policy.Error{Code: domain.CodeConflict, Message: "only a blocked cold backup may be aborted"}
	}
	verify := e.ColdBackupAbortVerifier
	if verify == nil {
		return result, &policy.Error{Code: domain.CodePolicyDeny, Message: "backup abort source verifier not configured"}
	}
	e.liveMu.Lock()
	if _, live := e.liveOps[op.OperationID]; live {
		e.liveMu.Unlock()
		return result, &policy.Error{Code: domain.CodeConflict, Message: "backup collector/resolver is still live"}
	}
	if err = e.Store.CheckBackupAbortClaim(op.OperationID, b); err != nil {
		e.liveMu.Unlock()
		return result, err
	}
	if e.liveOps == nil {
		e.liveOps = map[string]struct{}{}
	}
	e.liveOps[op.OperationID] = struct{}{}
	e.liveMu.Unlock()
	defer e.endLive(op.OperationID)
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.authorizeColdBackup(b.SourceVM.LibvirtUUID); err != nil {
			return err
		}
		if !e.isLive(op.OperationID) {
			return &policy.Error{Code: domain.CodeConflict, Message: "backup abort process owner missing"}
		}
		return e.Store.CheckBackupAbortClaim(op.OperationID, b)
	}
	if err = guard(); err != nil {
		return result, err
	}
	proof, err := verify(ctx, b)
	if err != nil {
		return result, err
	}
	if err = proof.Validate(b); err != nil {
		return result, err
	}
	if err = guard(); err != nil {
		return result, err
	}
	result.Operation, err = e.Store.AbortColdBackup(op.OperationID, b, proof)
	return result, err
}
