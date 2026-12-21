package executor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

type ProjectManagedPostgreSQLTLS struct {
	CertificatePEM string
	PrivateKeyPEM  string
}

// ProjectManagedPostgreSQLCredentials is supplied by the protected deployment
// profile. It is never serialized into a request journal or a state response.
type ProjectManagedPostgreSQLCredentials struct {
	CredentialRef       string
	ApplicationPassword string
	ReplicationPassword string
	CAPEM               string
	TLS                 [2]ProjectManagedPostgreSQLTLS
}

// ProjectManagedPostgreSQLGuestConfig is sent only to the fixed guest agent.
type ProjectManagedPostgreSQLGuestConfig struct {
	Mode                string `json:"mode"`
	FilesystemUUID      string `json:"filesystem_uuid"`
	SizeGiB             int    `json:"data_size_gib"`
	MemberIP            string `json:"member_ip"`
	PeerIP              string `json:"peer_ip"`
	AppsCIDR            string `json:"apps_cidr"`
	DatabaseName        string `json:"database_name"`
	AppRole             string `json:"app_role"`
	CredentialRef       string `json:"credential_ref"`
	ApplicationPassword string `json:"app_password,omitempty"`
	ReplicationPassword string `json:"replication_password"`
	SystemIdentifier    string `json:"system_identifier,omitempty"`
	CAPEM               string `json:"ca_pem"`
	CertificatePEM      string `json:"cert_pem"`
	PrivateKeyPEM       string `json:"key_pem"`
}

type managedPostgreSQLGuestBackend interface {
	ProjectNetworkBackend
	ProjectPostgreSQLConfigured() bool
	ConfigureManagedPostgreSQLGuest(context.Context, store.ManagedPostgreSQLDataMember, ProjectManagedPostgreSQLGuestConfig) (string, error)
}

func (credentials ProjectManagedPostgreSQLCredentials) validateTLS(members [2]store.ManagedPostgreSQLDataMember, endpoint string) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(credentials.CAPEM)) {
		return fmt.Errorf("managed PostgreSQL CA is unavailable")
	}
	for i, material := range credentials.TLS {
		pair, err := tls.X509KeyPair([]byte(material.CertificatePEM), []byte(material.PrivateKeyPEM))
		if err != nil || len(pair.Certificate) == 0 {
			return fmt.Errorf("managed PostgreSQL certificate or key is invalid")
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || leaf.IsCA {
			return fmt.Errorf("managed PostgreSQL leaf certificate is invalid")
		}
		intermediates := x509.NewCertPool()
		for _, raw := range pair.Certificate[1:] {
			certificate, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("managed PostgreSQL intermediate certificate is invalid")
			}
			intermediates.AddCert(certificate)
		}
		options := x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: endpoint}
		if _, err := leaf.Verify(options); err != nil || leaf.VerifyHostname(members[i].VM.IP) != nil {
			return fmt.Errorf("managed PostgreSQL certificate does not cover the reserved endpoint and member")
		}
	}
	return nil
}

// ConfigureProjectManagedPostgreSQL runs guest setup only after the exact
// member starts and peer isolation policy have been read back.
func (e *Executor) ConfigureProjectManagedPostgreSQL(ctx context.Context, id string, credentials ProjectManagedPostgreSQLCredentials) (string, error) {
	backend, ok := e.ProjectNetwork.(managedPostgreSQLGuestBackend)
	if !ok || !backend.ProjectPostgreSQLConfigured() || !e.ProjectSubnetVMConfigured() {
		return "", &policy.Error{Code: domain.CodePolicyDeny, Message: "managed PostgreSQL requires the fixed guest backend"}
	}
	if !e.tryBeginManagedPostgreSQL(id) {
		return "", &policy.Error{Code: domain.CodeConflict, Message: "original managed PostgreSQL worker is active"}
	}
	defer e.endLive(id)
	unlock, err := backend.LockProjectNetwork(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()
	members, err := e.Store.ManagedPostgreSQLDataMembers(id)
	if err != nil {
		return "", err
	}
	_, token, err := e.Store.ManagedPostgreSQLReplicationRequest(id)
	if err != nil {
		return "", err
	}
	network, err := e.Store.GetOperationByClientToken(token)
	if err != nil || network.Status != domain.OpSucceeded {
		return "", &policy.Error{Code: domain.CodeUnknownState, Message: "original replication policy is unconfirmed"}
	}
	op, err := e.Store.GetOperation(id)
	if err != nil {
		return "", err
	}
	var spec store.ProjectManagedPostgreSQLSpec
	if json.Unmarshal([]byte(op.Payload), &spec) != nil {
		return "", &policy.Error{Code: domain.CodeUnknownState, Message: "managed PostgreSQL intent is unreadable"}
	}
	_, reservation, err := e.Store.PrepareManagedPostgreSQL(spec, op.ClientToken)
	if err != nil {
		return "", err
	}
	if err := credentials.validateTLS(members, reservation.WriteIP.String()); err != nil {
		return "", &policy.Error{Code: domain.CodeOwnership, Message: err.Error()}
	}
	var appsCIDR string
	networks, err := e.Store.ProjectNetworks()
	if err != nil {
		return "", err
	}
	for _, subnet := range networks {
		if subnet.ID == spec.AppsSubnetID && subnet.VPCID == spec.VPCID {
			appsCIDR = subnet.CIDR
			break
		}
	}
	if appsCIDR == "" {
		return "", &policy.Error{Code: domain.CodeOwnership, Message: "original PostgreSQL apps subnet unavailable"}
	}
	var systemIdentifier string
	for i, member := range members {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		config := ProjectManagedPostgreSQLGuestConfig{
			Mode: "prepare-primary", FilesystemUUID: member.FilesystemUUID, SizeGiB: member.SizeGiB,
			MemberIP: member.VM.IP, PeerIP: members[1-i].VM.IP, AppsCIDR: appsCIDR,
			DatabaseName: spec.DatabaseName, AppRole: spec.AppRole, CredentialRef: credentials.CredentialRef,
			ApplicationPassword: credentials.ApplicationPassword, ReplicationPassword: credentials.ReplicationPassword,
			CAPEM: credentials.CAPEM, CertificatePEM: credentials.TLS[i].CertificatePEM, PrivateKeyPEM: credentials.TLS[i].PrivateKeyPEM,
		}
		if i == 1 {
			config.Mode, config.SystemIdentifier, config.ApplicationPassword = "prepare-standby", systemIdentifier, ""
		}
		observed, err := backend.ConfigureManagedPostgreSQLGuest(ctx, member, config)
		if err != nil {
			return "", err
		}
		parsed, parseErr := strconv.ParseUint(observed, 10, 64)
		if parseErr != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != observed || (i == 1 && observed != systemIdentifier) {
			return "", &policy.Error{Code: domain.CodeUnknownState, Message: "PostgreSQL system identifiers differ between members"}
		}
		systemIdentifier = observed
	}
	return systemIdentifier, nil
}
