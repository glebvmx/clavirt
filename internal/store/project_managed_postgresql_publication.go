package store

import (
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// ManagedPostgreSQLPublicationRequest builds the last network change using
// PostgreSQL identity observed by the fixed guest agent. Publication atomically
// removes the temporary replication policy and installs the cluster routes.
func (s *Store) ManagedPostgreSQLPublicationRequest(id, systemIdentifier, credentialRef string) (ProjectNetworkRequest, string, error) {
	var request ProjectNetworkRequest
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil {
		return request, "", sgError(domain.CodePolicyDeny, "managed PostgreSQL needs the project journal")
	}
	if _, err := s.db.Exec(`BEGIN`); err != nil {
		return request, "", err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return request, "", err
	}
	if op.OpType != OpProjectManagedPostgreSQL || op.Status != domain.OpRunning || op.Stage != managedPostgreSQLProvisioning {
		return request, "", sgError(domain.CodeConflict, "managed PostgreSQL intent is outside publication")
	}
	if _, err := projectTokenActor(op.ClientToken, s.project.Authority()); err != nil {
		return request, "", err
	}
	token := managedPostgreSQLChildToken(op, "publish")
	prior, err := s.getOperationByClientTokenLocked(token)
	if err == nil {
		if prior.OpType != OpProjectNetwork || json.Unmarshal([]byte(prior.Payload), &request) != nil ||
			request.ManagedPostgreSQLOperationID != id || request.PostgreSQL == nil ||
			request.PostgreSQL.Spec.SystemIdentifier != systemIdentifier || request.PostgreSQL.Spec.CredentialRef != credentialRef {
			return request, "", sgError(domain.CodeOwnership, "PostgreSQL publication proof differs from original intent")
		}
		return request, token, nil
	}
	var absent *policy.Error
	if !errors.As(err, &absent) || absent.Code != domain.CodeNotFound {
		return request, "", err
	}
	networks, err := s.projectNetworksLocked()
	if err != nil {
		return request, "", err
	}
	var spec ProjectManagedPostgreSQLSpec
	if json.Unmarshal([]byte(op.Payload), &spec) != nil || !spec.valid() {
		return request, "", sgError(domain.CodeUnknownState, "managed PostgreSQL specification is unreadable")
	}
	parent, err := spec.validateNetwork(networks)
	if err != nil {
		return request, "", err
	}
	request, err = s.managedPostgreSQLPublicationLocked(op, spec, parent, systemIdentifier, credentialRef)
	return request, token, err
}

func (s *Store) managedPostgreSQLPublicationLocked(op domain.Operation, spec ProjectManagedPostgreSQLSpec, parent ProjectNetwork,
	systemIdentifier, credentialRef string) (ProjectNetworkRequest, error) {
	var request ProjectNetworkRequest
	replication, err := s.getOperationByClientTokenLocked(managedPostgreSQLChildToken(op, "replication"))
	if err != nil {
		return request, err
	}
	if replication.OpType != OpProjectNetwork || replication.Status != domain.OpSucceeded {
		return request, sgError(domain.CodeUnknownState, "original PostgreSQL replication policy is unresolved")
	}
	plan, err := s.projectNetworkPlanLocked(replication.OperationID)
	if err != nil {
		return request, err
	}
	if plan.Before == nil || plan.Before.ID != parent.ID || plan.Before.SecurityGroups == nil || !SameProjectNetwork(plan.After, &parent) {
		return request, sgError(domain.CodeOCC, "PostgreSQL VPC differs from its original replication policy")
	}
	reservation, err := s.managedPostgreSQLReservationLocked(op.OperationID)
	if err != nil {
		return request, err
	}
	members, err := s.managedPostgreSQLMembersLocked(op, spec.DBSubnetID)
	if err != nil {
		return request, err
	}
	return ProjectNetworkRequest{
		ID: parent.ID, ExpectedVersion: parent.Version, ManagedPostgreSQLOperationID: op.OperationID,
		SecurityGroups: plan.Before.SecurityGroups,
		PostgreSQL: &ProjectPostgreSQLChange{Name: spec.Name, Spec: ProjectPostgreSQLSpec{
			VPCID: spec.VPCID, AppsSubnetID: spec.AppsSubnetID, DBSubnetID: spec.DBSubnetID, AppsGroup: spec.AppsGroup,
			PrimaryVMID: members[0].VmID, StandbyVMID: members[1].VmID, WriteIP: reservation.WriteIP,
			SystemIdentifier: systemIdentifier, CredentialRef: credentialRef,
		}},
	}, nil
}

func (s *Store) verifyManagedPostgreSQLPublicationLocked(request ProjectNetworkRequest, parent ProjectNetwork) error {
	op, err := s.getOperationLocked(request.ManagedPostgreSQLOperationID)
	if err != nil {
		return err
	}
	var spec ProjectManagedPostgreSQLSpec
	if json.Unmarshal([]byte(op.Payload), &spec) != nil || !spec.valid() || spec.VPCID != parent.ID {
		return sgError(domain.CodeOwnership, "managed PostgreSQL publication differs from its project")
	}
	proof := request.PostgreSQL.Spec
	expected, err := s.managedPostgreSQLPublicationLocked(op, spec, parent, proof.SystemIdentifier, proof.CredentialRef)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(request, expected) {
		return sgError(domain.CodeOwnership, "managed PostgreSQL publication differs from original intent")
	}
	return nil
}

// FinishManagedPostgreSQL records readiness only after the native publication
// operation has committed its observed state.
func (s *Store) FinishManagedPostgreSQL(id string) (ProjectPostgreSQL, error) {
	var cluster ProjectPostgreSQL
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.project == nil {
		return cluster, sgError(domain.CodePolicyDeny, "managed PostgreSQL needs the project journal")
	}
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return cluster, err
	}
	defer s.db.Exec(`ROLLBACK`)
	op, err := s.getOperationLocked(id)
	if err != nil {
		return cluster, err
	}
	if op.OpType != OpProjectManagedPostgreSQL ||
		(op.Status != domain.OpRunning || op.Stage != managedPostgreSQLProvisioning) &&
			(op.Status != domain.OpSucceeded || op.Stage != managedPostgreSQLReady) {
		return cluster, sgError(domain.CodeConflict, "managed PostgreSQL intent cannot complete")
	}
	if _, err := projectTokenActor(op.ClientToken, s.project.Authority()); err != nil {
		return cluster, err
	}
	published, err := s.getOperationByClientTokenLocked(managedPostgreSQLChildToken(op, "publish"))
	if err != nil {
		return cluster, err
	}
	if published.OpType != OpProjectNetwork || published.Status != domain.OpSucceeded {
		return cluster, sgError(domain.CodeUnknownState, "managed PostgreSQL publication is unresolved")
	}
	var request ProjectNetworkRequest
	if json.Unmarshal([]byte(published.Payload), &request) != nil || request.ManagedPostgreSQLOperationID != id || request.PostgreSQL == nil {
		return cluster, sgError(domain.CodeOwnership, "publication receipt differs from original managed PostgreSQL")
	}
	networks, err := s.projectNetworksLocked()
	if err != nil {
		return cluster, err
	}
	clusterID := projectPostgreSQLID(published.ClientToken)
	for _, candidate := range networks[request.ID].PostgreSQL {
		if candidate.ID == clusterID && candidate.ManagedOperationID == id && candidate.Spec.WriteIP == request.PostgreSQL.Spec.WriteIP &&
			candidate.Spec.SystemIdentifier == request.PostgreSQL.Spec.SystemIdentifier {
			cluster = candidate
			break
		}
	}
	if cluster.ID == "" {
		return cluster, sgError(domain.CodeUnknownState, "managed PostgreSQL publication readback unavailable")
	}
	if op.Status == domain.OpSucceeded {
		return cluster, nil
	}
	if _, err := s.db.Exec(`UPDATE operations SET status=?,stage=?,updated_at=? WHERE operation_id=?`,
		domain.OpSucceeded, managedPostgreSQLReady, float64(time.Now().UnixNano())/1e9, id); err != nil {
		return cluster, err
	}
	return cluster, s.sgCommitLocked()
}
