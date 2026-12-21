package executor

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
	"github.com/glebvmx/clavirt/internal/store"
)

type ProjectManagedPostgreSQLCredentialFiles struct {
	CredentialRef           string `json:"credential_ref"`
	CACertificateFile       string `json:"ca_certificate_file"`
	CAKeyFile               string `json:"ca_key_file"`
	ApplicationPasswordFile string `json:"application_password_file"`
	ReplicationPasswordFile string `json:"replication_password_file"`
}

type managedPostgreSQLTLSBundle struct {
	ProfileSHA256 string
	Members       [2]ProjectManagedPostgreSQLTLS
}

// LoadProjectManagedPostgreSQLCredentials issues two private leaves covering
// the reserved write IP and the exact member IPs. The leaves survive retries
// in the existing private project directory. Passwords stay in profile files.
func (e *Executor) LoadProjectManagedPostgreSQLCredentials(id string, files ProjectManagedPostgreSQLCredentialFiles) (ProjectManagedPostgreSQLCredentials, error) {
	var credentials ProjectManagedPostgreSQLCredentials
	dir, err := e.Store.ManagedPostgreSQLCredentialsDir(id)
	if err != nil {
		return credentials, err
	}
	members, err := e.Store.ManagedPostgreSQLDataMembers(id)
	if err != nil {
		return credentials, err
	}
	op, err := e.Store.GetOperation(id)
	if err != nil {
		return credentials, err
	}
	var spec store.ProjectManagedPostgreSQLSpec
	if json.Unmarshal([]byte(op.Payload), &spec) != nil {
		return credentials, fmt.Errorf("managed PostgreSQL intent is unreadable")
	}
	_, reservation, err := e.Store.PrepareManagedPostgreSQL(spec, op.ClientToken)
	if err != nil {
		return credentials, err
	}
	caPEM, caKey, appPassword, replicationPassword, err := readManagedPostgreSQLCredentialFiles(files)
	if err != nil {
		return credentials, err
	}
	credentials = ProjectManagedPostgreSQLCredentials{
		CredentialRef: files.CredentialRef, CAPEM: string(caPEM),
		ApplicationPassword: strings.TrimSpace(string(appPassword)), ReplicationPassword: strings.TrimSpace(string(replicationPassword)),
	}
	privateProfile, err := json.Marshal([]string{credentials.CredentialRef, credentials.CAPEM, credentials.ApplicationPassword, credentials.ReplicationPassword})
	if err != nil {
		return ProjectManagedPostgreSQLCredentials{}, err
	}
	profileHash := fmt.Sprintf("%x", sha256.Sum256(privateProfile))
	if err := requireManagedPostgreSQLPrivateDir(dir); err != nil {
		return ProjectManagedPostgreSQLCredentials{}, err
	}
	path := filepath.Join(dir, "server-tls.json")
	raw, err := fssecure.ReadOwnerOnlyFile(path)
	if errors.Is(err, os.ErrNotExist) {
		bundle := managedPostgreSQLTLSBundle{ProfileSHA256: profileHash}
		for i, member := range members {
			bundle.Members[i], err = issueManagedPostgreSQLLeaf(caPEM, caKey, reservation.WriteIP.String(), member.VM.IP)
			if err != nil {
				return ProjectManagedPostgreSQLCredentials{}, err
			}
		}
		if err := writeManagedPostgreSQLTLSBundle(dir, path, bundle); err != nil {
			return ProjectManagedPostgreSQLCredentials{}, err
		}
		raw, err = fssecure.ReadOwnerOnlyFile(path)
	}
	var saved managedPostgreSQLTLSBundle
	if err != nil || len(raw) > 32<<10 || json.Unmarshal(raw, &saved) != nil || saved.ProfileSHA256 != profileHash {
		return ProjectManagedPostgreSQLCredentials{}, fmt.Errorf("managed PostgreSQL credentials differ from the original profile")
	}
	credentials.TLS = saved.Members
	if err := credentials.validateTLS(members, reservation.WriteIP.String()); err != nil {
		return ProjectManagedPostgreSQLCredentials{}, err
	}
	return credentials, nil
}

func readManagedPostgreSQLCredentialFiles(files ProjectManagedPostgreSQLCredentialFiles) (ca, key, app, repl []byte, err error) {
	for _, item := range []struct {
		path string
		out  *[]byte
	}{{files.CACertificateFile, &ca}, {files.CAKeyFile, &key}, {files.ApplicationPasswordFile, &app}, {files.ReplicationPasswordFile, &repl}} {
		data, err := fssecure.ReadOwnerOnlyFile(item.path)
		if err != nil || len(data) == 0 || len(data) > 4096 {
			return nil, nil, nil, nil, fmt.Errorf("managed PostgreSQL credential file unavailable or invalid")
		}
		*item.out = data
	}
	return ca, key, app, repl, nil
}

func requireManagedPostgreSQLPrivateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(dir)
	resolved, resolveErr := filepath.EvalSymlinks(dir)
	if err != nil || resolveErr != nil || resolved != dir || !info.IsDir() || info.Mode().Perm() != 0o700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("managed PostgreSQL credential directory is not private and canonical")
	}
	return nil
}

func writeManagedPostgreSQLTLSBundle(dir, path string, bundle managedPostgreSQLTLSBundle) error {
	file, err := os.CreateTemp(dir, ".server-tls-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(bundle); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := os.Link(file.Name(), path); err != nil && !os.IsExist(err) {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func issueManagedPostgreSQLLeaf(caPEM, caKey []byte, endpoint, member string) (ProjectManagedPostgreSQLTLS, error) {
	var material ProjectManagedPostgreSQLTLS
	if net.ParseIP(endpoint).To4() == nil || net.ParseIP(member).To4() == nil || endpoint == member {
		return material, fmt.Errorf("managed PostgreSQL leaf addresses are invalid")
	}
	issuer, err := tls.X509KeyPair(caPEM, caKey)
	if err != nil || len(issuer.Certificate) != 1 {
		return material, fmt.Errorf("managed PostgreSQL CA certificate or key is invalid")
	}
	ca, err := x509.ParseCertificate(issuer.Certificate[0])
	signer, ok := issuer.PrivateKey.(crypto.Signer)
	now := time.Now()
	if err != nil || !ok || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || ca.NotBefore.After(now) || !ca.NotAfter.After(now.Add(time.Hour)) {
		return material, fmt.Errorf("managed PostgreSQL CA cannot issue server certificates")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return material, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return material, err
	}
	until := now.Add(30 * 24 * time.Hour)
	if ca.NotAfter.Before(until) {
		until = ca.NotAfter
	}
	from := now.Add(-2 * time.Minute)
	if ca.NotBefore.After(from) {
		from = ca.NotBefore
	}
	cert := &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)), NotBefore: from, NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP(endpoint), net.ParseIP(member)},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, signer)
	if err != nil {
		return material, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return material, err
	}
	return ProjectManagedPostgreSQLTLS{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}, nil
}
