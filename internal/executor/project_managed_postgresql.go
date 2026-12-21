package executor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

// ProjectManagedPostgreSQLImage is selected by the deployment profile. The
// project request contains neither image paths nor guest access material.
type ProjectManagedPostgreSQLImage struct {
	Digest            string
	SSHAuthorizedKeys []string
}

type ProjectManagedPostgreSQLMembers struct {
	Operation   domain.Operation
	Reservation store.ManagedPostgreSQLReservation
	VMs         [2]domain.VmRecord
}

// ProvisionProjectManagedPostgreSQLMembers reserves the cluster intent and
// creates and boots its two members through the ordinary project VM executor.
// It permits replication between the members before PostgreSQL setup.
func (e *Executor) ProvisionProjectManagedPostgreSQLMembers(ctx context.Context, spec store.ProjectManagedPostgreSQLSpec,
	token string, image ProjectManagedPostgreSQLImage) (out ProjectManagedPostgreSQLMembers, err error) {
	if !e.ProjectSubnetVMConfigured() {
		return out, &policy.Error{Code: domain.CodePolicyDeny, Message: "managed PostgreSQL requires project subnet provisioning"}
	}
	if err := provisioner.ValidateSSHKeys(image.SSHAuthorizedKeys); err != nil {
		return out, err
	}
	image.Digest, err = provisioner.ImageDigest(image.Digest)
	if err != nil {
		return out, err
	}
	profile, err := json.Marshal(image)
	if err != nil {
		return out, err
	}
	fingerprint := sha256.Sum256(profile)
	out.Operation, out.Reservation, err = e.Store.PrepareManagedPostgreSQL(spec, token)
	if err != nil {
		return out, err
	}
	if out.Operation.Status == domain.OpSucceeded {
		return out, nil
	}
	resuming := out.Operation.Status == domain.OpRunning
	id := out.Operation.OperationID
	if !e.tryBeginManagedPostgreSQL(id) {
		return out, &policy.Error{Code: domain.CodeConflict, Message: "original managed PostgreSQL worker is active"}
	}
	defer e.endLive(id)
	intents, err := e.Store.StartManagedPostgreSQLProvisioning(id, fingerprint)
	if err != nil {
		return out, err
	}
	out.Operation, err = e.Store.GetOperation(id)
	if err != nil {
		return out, err
	}
	for i, intent := range intents {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		create := CreateSpec{
			Name: intent.Name, ClientToken: intent.CreateToken, SubnetID: spec.DBSubnetID, StartStopped: true,
			ImageDigest: image.Digest, ConfigHash: fmt.Sprintf("%x", fingerprint), SSHAuthorizedKeys: image.SSHAuthorizedKeys,
			VCPUs: spec.Member.CPU, MemoryMB: spec.Member.MemoryMiB, DiskGB: store.ManagedPostgreSQLOSDiskGiB,
			DataDiskGB: spec.Member.DataSizeGiB, DataProtected: true,
		}
		op, vm, err := e.createVMContext(ctx, create, true)
		var unknown *policy.Error
		if errors.As(err, &unknown) && unknown.Code == domain.CodeUnknownState && op.OperationID != "" &&
			(op.Status == domain.OpRunning || op.Status == domain.OpBlocked) && !e.isLive(op.OperationID) {
			// Resolve observes the original libvirt UUID and DATA first. It
			// publishes a matched native definition without defining a new VM.
			_, vm, err = e.ResolveProjectSubnetCreate(ctx, op.OperationID)
			if err != nil && resuming && op.Status == domain.OpBlocked {
				vm, err = e.redispatchAbsentManagedMember(ctx, id, op.OperationID, create)
			}
		}
		if err != nil {
			return out, err
		}
		if vm.Name != intent.Name || vm.SubnetID != spec.DBSubnetID || !vm.DataProtected {
			return out, &policy.Error{Code: domain.CodeOwnership, Message: "managed PostgreSQL VM differs from its child intent"}
		}
		out.VMs[i] = vm
	}
	for i, intent := range intents {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		vm := out.VMs[i]
		op, err := e.startVM(vm.VmID, 1, intent.StartToken, nil, true)
		var unknown *policy.Error
		if errors.As(err, &unknown) && unknown.Code == domain.CodeUnknownState && op.Status == domain.OpBlocked {
			_, err = e.ResolveBlocked(ResolveBlockedSpec{VmID: vm.VmID, OperationID: op.OperationID, ExpectedVersion: vm.Version})
		}
		if err != nil {
			return out, err
		}
		active, err := e.Store.GetVM(vm.VmID)
		if err != nil {
			return out, err
		}
		if active.State != domain.VmActive || active.LibvirtUUID != vm.LibvirtUUID || active.ActiveGenerationID != vm.ActiveGenerationID {
			return out, &policy.Error{Code: domain.CodeOwnership, Message: "original PostgreSQL member is not active"}
		}
		out.VMs[i] = active
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	replication, replicationToken, err := e.Store.ManagedPostgreSQLReplicationRequest(id)
	if err != nil {
		return out, err
	}
	if _, _, err := e.ExecuteProjectNetwork(ctx, replication, replicationToken); err != nil {
		return out, err
	}
	return out, nil
}

func (e *Executor) BootstrapProjectManagedPostgreSQL(ctx context.Context, spec store.ProjectManagedPostgreSQLSpec, token string,
	image ProjectManagedPostgreSQLImage, files ProjectManagedPostgreSQLCredentialFiles) (domain.Operation, store.ProjectPostgreSQL, error) {
	var cluster store.ProjectPostgreSQL
	backend, ok := e.ProjectNetwork.(managedPostgreSQLGuestBackend)
	if !ok || !backend.ProjectPostgreSQLConfigured() || !e.ProjectSubnetVMConfigured() {
		return domain.Operation{}, cluster, &policy.Error{Code: domain.CodePolicyDeny, Message: "managed PostgreSQL provisioning and guest backend required"}
	}
	provisioned, err := e.ProvisionProjectManagedPostgreSQLMembers(ctx, spec, token, image)
	op := provisioned.Operation
	if err != nil {
		return op, cluster, err
	}
	if op.Status == domain.OpSucceeded {
		cluster, err := e.Store.FinishManagedPostgreSQL(op.OperationID)
		return op, cluster, err
	}
	credentials, err := e.LoadProjectManagedPostgreSQLCredentials(op.OperationID, files)
	if err != nil {
		return op, cluster, err
	}
	identifier, err := e.ConfigureProjectManagedPostgreSQL(ctx, op.OperationID, credentials)
	if err != nil {
		return op, cluster, err
	}
	cluster, err = e.PublishProvisionedManagedPostgreSQL(ctx, op.OperationID, identifier, credentials.CredentialRef)
	if err != nil {
		return op, cluster, err
	}
	op, err = e.Store.GetOperation(op.OperationID)
	return op, cluster, err
}

func (e *Executor) tryBeginManagedPostgreSQL(operationID string) bool {
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	if _, exists := e.liveOps[operationID]; exists {
		return false
	}
	if e.liveOps == nil {
		e.liveOps = make(map[string]struct{})
	}
	e.liveOps[operationID] = struct{}{}
	return true
}

func (e *Executor) PrepareProjectManagedPostgreSQLData(ctx context.Context, id string) error {
	backend, ok := e.ProjectNetwork.(interface {
		ProjectNetworkBackend
		PrepareManagedPostgreSQLGuestData(context.Context, store.ManagedPostgreSQLDataMember) error
	})
	if !ok || !e.ProjectSubnetVMConfigured() {
		return &policy.Error{Code: domain.CodePolicyDeny, Message: "managed PostgreSQL requires the fixed guest DATA backend"}
	}
	if !e.tryBeginManagedPostgreSQL(id) {
		return &policy.Error{Code: domain.CodeConflict, Message: "original managed PostgreSQL worker is active"}
	}
	defer e.endLive(id)
	unlock, err := backend.LockProjectNetwork(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	members, err := e.Store.ManagedPostgreSQLDataMembers(id)
	if err != nil {
		return err
	}
	for _, member := range members {
		if err := backend.PrepareManagedPostgreSQLGuestData(ctx, member); err != nil {
			return err
		}
	}
	return nil
}

// PublishProvisionedManagedPostgreSQL uses the observed PostgreSQL identity
// after guest setup. Native publication verifies the pair before completion.
func (e *Executor) PublishProvisionedManagedPostgreSQL(ctx context.Context, id, systemIdentifier, credentialRef string) (store.ProjectPostgreSQL, error) {
	if !e.tryBeginManagedPostgreSQL(id) {
		return store.ProjectPostgreSQL{}, &policy.Error{Code: domain.CodeConflict, Message: "original managed PostgreSQL worker is active"}
	}
	defer e.endLive(id)
	op, err := e.Store.GetOperation(id)
	if err != nil {
		return store.ProjectPostgreSQL{}, err
	}
	if op.OpType == store.OpProjectManagedPostgreSQL && op.Status == domain.OpSucceeded {
		cluster, err := e.Store.FinishManagedPostgreSQL(id)
		if err == nil && (cluster.Spec.SystemIdentifier != systemIdentifier || cluster.Spec.CredentialRef != credentialRef) {
			return store.ProjectPostgreSQL{}, &policy.Error{Code: domain.CodeOwnership, Message: "PostgreSQL publication proof differs from original intent"}
		}
		return cluster, err
	}
	request, token, err := e.Store.ManagedPostgreSQLPublicationRequest(id, systemIdentifier, credentialRef)
	if err != nil {
		return store.ProjectPostgreSQL{}, err
	}
	if _, _, err := e.ExecuteProjectNetwork(ctx, request, token); err != nil {
		return store.ProjectPostgreSQL{}, err
	}
	return e.Store.FinishManagedPostgreSQL(id)
}
