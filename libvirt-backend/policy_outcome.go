package libvirtbackend

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/store"
)

var policyDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Trusted per-job server configuration, never staff JSON. Constructor validation
// is pure; credentials, libvirt and network IO occur only in bounded workers.
// No CLI/runtime wiring or default execution grant is introduced here.
type BackupPolicyVerificationTarget struct {
	URL                     string `json:"url"`
	CA                      string `json:"ca"`
	Certificate             string `json:"cert"`
	Key                     string `json:"key"`
	ServerCertificateSHA256 string `json:"server_cert_sha256"`
	SourceNode              string `json:"source_node"`
	SourceHost              string `json:"source_host"`
	TargetHost              string `json:"target_host"`
	VMID                    string `json:"vm_id"`
	VMUUID                  string `json:"vm_uuid"`
	SlotOperationID         string `json:"policy_slot_operation_id"`
	SlotKey                 string `json:"policy_slot_key"`
	PolicyHash              string `json:"policy_hash"`
	SourceBindingSHA256     string `json:"source_binding"`
	MaxBytes                int64  `json:"max_bytes"`
}

func (t BackupPolicyVerificationTarget) validate() error { return t.validateScope(true) }
func (t BackupPolicyVerificationTarget) validateScope(bound bool) error {
	return t.validateJobScope(bound, false)
}
func (t BackupPolicyVerificationTarget) validateJobScope(bound, template bool) error {
	if bound && !policyDigest.MatchString(t.SourceBindingSHA256) || !bound && t.SourceBindingSHA256 != "" {
		return fmt.Errorf("invalid policy checkpoint binding mode")
	}
	u, e := url.Parse(t.URL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Opaque != "" || t.SourceHost == t.TargetHost || (!template && len(t.SlotOperationID) == 0) || (template && t.SlotOperationID != "") || len(t.SlotOperationID) > 256 || t.VMID == "" || t.SourceNode == "" || t.MaxBytes <= 0 || t.MaxBytes > 1<<40 {
		return fmt.Errorf("invalid private policy verifier scope")
	}
	for _, v := range []string{t.SourceHost, t.TargetHost, t.VMUUID} {
		p, e := executor.ParseAllowHostMutateUUID(v)
		if e != nil || p != v || v == "00000000-0000-0000-0000-000000000000" {
			return fmt.Errorf("invalid policy verifier identity")
		}
	}
	for _, v := range []string{t.ServerCertificateSHA256, t.SlotKey, t.PolicyHash} {
		if !policyDigest.MatchString(v) {
			return fmt.Errorf("invalid policy verifier digest")
		}
	}
	for _, p := range []string{t.CA, t.Certificate, t.Key} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fmt.Errorf("invalid policy PKI path")
		}
	}
	return nil
}
func (t BackupPolicyVerificationTarget) bind(i store.BackupPolicyCheckpointIntent) error {
	if t.validate() != nil {
		return fmt.Errorf("invalid bound policy verifier")
	}
	return t.bindIntent(i)
}
func (t BackupPolicyVerificationTarget) bindIntent(i store.BackupPolicyCheckpointIntent) error {
	key, e := i.Slot.Key()
	checkpoint, _ := store.BackupPolicyCheckpointKey(i.Slot)
	if e != nil || key != t.SlotKey || i.Schema != 1 || i.SlotOperationID != t.SlotOperationID || i.Key != checkpoint || i.Slot.PolicyHash != t.PolicyHash || i.Slot.SourceNode != t.SourceNode || i.Slot.SourceHost != t.SourceHost || i.Slot.TargetHost != t.TargetHost || i.Slot.VMID != t.VMID || i.Slot.VMUUID != t.VMUUID || i.Owner.NodeID != t.SourceNode || i.Owner.VmID != t.VMID || i.Owner.LibvirtUUID != t.VMUUID || !i.Owner.DataProtected || i.Owner.Version < i.Slot.ExpectedVersion || i.CaptureID == "" {
		return fmt.Errorf("policy verifier original intent differs")
	}
	return nil
}

type nativePolicyOutcomeProvider struct {
	source     LocalBackupSource
	imported   *ImportedBackupSource
	target     BackupPolicyVerificationTarget
	worker     ColdMigrationWorkerConfig
	command    func(context.Context) *exec.Cmd // private controlled-process tests only
	checkpoint *policySourceDescriptor
}

func NewLocalBackupPolicyOutcomeProvider(s LocalBackupSource, t BackupPolicyVerificationTarget, w ColdMigrationWorkerConfig) (executor.BackupPolicyOutcomeProvider, error) {
	if s.Validate() != nil || t.validate() != nil || w.Validate() != nil || s.ID != t.SourceNode || s.HostUUID != t.SourceHost {
		return nil, fmt.Errorf("invalid native policy verifier configuration")
	}
	return &nativePolicyOutcomeProvider{source: s, target: t, worker: w}, nil
}
func NewImportedBackupPolicyOutcomeProvider(s ImportedBackupSource, t BackupPolicyVerificationTarget, w ColdMigrationWorkerConfig) (executor.BackupPolicyOutcomeProvider, error) {
	if s.Validate() != nil || t.validate() != nil || w.Validate() != nil || s.ID != t.SourceNode || s.HostUUID != t.SourceHost || s.UUID != t.VMUUID {
		return nil, fmt.Errorf("invalid imported policy verifier configuration")
	}
	return &nativePolicyOutcomeProvider{imported: &s, target: t, worker: w}, nil
}

func (p *nativePolicyOutcomeProvider) SourceIdentity(ctx context.Context, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
	var zero executor.ColdMigrateNodeIdentity
	if p.imported != nil {
		if p.source != (LocalBackupSource{}) || vm.VmID != p.target.VMID || vm.LibvirtUUID != p.target.VMUUID {
			return zero, fmt.Errorf("mixed imported policy source scope")
		}
		return p.worker.observeImportedPolicySource(ctx, *p.imported, vm, p.command)
	}
	if ctx.Err() != nil || p.source.bind(vm) != nil || vm.VmID != p.target.VMID || vm.LibvirtUUID != p.target.VMUUID {
		return zero, fmt.Errorf("policy physical source outside scope")
	}
	return p.worker.observePolicySource(ctx, p.source, vm, p.command)
}

// Source-only bounded observation requires no fabricated publication target.
func (c ColdMigrationWorkerConfig) ObservePolicySource(ctx context.Context, s LocalBackupSource, vm domain.VmRecord) (executor.ColdMigrateNodeIdentity, error) {
	return c.observePolicySource(ctx, s, vm, nil)
}
func (c ColdMigrationWorkerConfig) observePolicySource(ctx context.Context, s LocalBackupSource, vm domain.VmRecord, command func(context.Context) *exec.Cmd) (executor.ColdMigrateNodeIdentity, error) {
	var zero executor.ColdMigrateNodeIdentity
	if ctx.Err() != nil || s.bind(vm) != nil {
		return zero, fmt.Errorf("policy physical source outside scope")
	}
	n := coldWorkerNode{config: c, command: command}
	r, e := n.call(ctx, coldWorkerRequest{Method: "policy-source-observe", PolicySource: &s, VM: vm}, nil, false)
	if e != nil {
		return zero, e
	}
	o := r.PolicySource
	if o == nil || o.Identity != s.ColdMigrateNodeIdentity || o.OwnerSHA256 != policyOwnerSHA(vm) || !policyDigest.MatchString(o.PersistentXMLSHA256) || !policyDigest.MatchString(o.RuntimeXMLSHA256) || !policyDigest.MatchString(o.FilesSHA256) {
		return zero, fmt.Errorf("policy physical source proof differs")
	}
	return o.Identity, ctx.Err()
}
func (p *nativePolicyOutcomeProvider) Open(ctx context.Context, i store.BackupPolicyCheckpointIntent, check func() error) (executor.BackupPolicyOutcomeLease, error) {
	deadline, ok := ctx.Deadline()
	if !ok || check == nil || p.target.bind(i) != nil {
		return nil, fmt.Errorf("owned original policy intent/deadline required")
	}
	if e := archiveGuard(ctx, check); e != nil {
		return nil, e
	}
	if _, e := p.SourceIdentity(ctx, i.Owner); e != nil {
		return nil, e
	}
	if e := archiveGuard(ctx, check); e != nil {
		return nil, e
	}
	// Freeze the full intent, including RawMessage/slice resources, at Open.
	raw, e := json.Marshal(i)
	if e != nil || len(raw) > 1<<20 {
		return nil, fmt.Errorf("policy intent exceeds bound")
	}
	var pinned store.BackupPolicyCheckpointIntent
	if e = json.Unmarshal(raw, &pinned); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	return &nativePolicyOutcomeLease{p: p, intent: pinned, ctx: ctx, cancel: cancel}, nil
}

type nativePolicyOutcomeLease struct {
	p               *nativePolicyOutcomeProvider
	intent          store.BackupPolicyCheckpointIntent
	ctx             context.Context
	cancel          context.CancelFunc
	mu              sync.Mutex
	started, closed bool
	done            chan struct{}
}

func (l *nativePolicyOutcomeLease) Close() error {
	l.mu.Lock()
	l.closed = true
	l.cancel()
	done := l.done
	l.mu.Unlock()
	if done != nil {
		<-done
	}
	return nil
}
func (l *nativePolicyOutcomeLease) Verify(parent context.Context, check func() error) (store.BackupPolicyPublicationProof, error) {
	var zero store.BackupPolicyPublicationProof
	l.mu.Lock()
	if l.closed || l.started || check == nil {
		l.mu.Unlock()
		return zero, fmt.Errorf("policy verification lease closed/already used")
	}
	l.started = true
	l.done = make(chan struct{})
	done := l.done
	l.mu.Unlock()
	defer close(done)
	deadline, _ := l.ctx.Deadline()
	if d, ok := parent.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if d := time.Now().Add(l.p.worker.TransferTimeout); d.Before(deadline) {
		deadline = d
	}
	ctx, cancel := context.WithDeadline(l.ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	if e := archiveGuard(ctx, check); e != nil {
		return zero, e
	}
	request := policyVerificationRequest{Target: l.p.target, Intent: l.intent, DeadlineNS: deadline.UnixNano()}
	n := coldWorkerNode{config: l.p.worker, command: l.p.command}
	type result struct {
		r coldWorkerResponse
		e error
	}
	finished := make(chan result, 1)
	go func() {
		r, e := n.call(ctx, coldWorkerRequest{Method: "policy-publication-verify", PolicyVerification: &request}, nil, true)
		finished <- result{r, e}
	}()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case got := <-finished:
			if got.e != nil {
				return zero, got.e
			}
			if e := archiveGuard(ctx, check); e != nil {
				return zero, e
			}
			if got.r.PolicyPublication == nil {
				return zero, fmt.Errorf("policy verification proof missing")
			}
			proof := *got.r.PolicyPublication
			if e := validateNativePolicyProof(l.p.target, l.intent, proof, time.Now()); e != nil {
				return zero, e
			}
			if d := l.p.checkpoint; d != nil && (proof.SnapshotSHA256 != d.SnapshotSHA256 || proof.SnapshotBytes != d.SnapshotBytes || proof.SourceBindingSHA256 != d.Binding) {
				return zero, fmt.Errorf("fresh target differs from produced source checkpoint")
			}
			return proof, nil
		case <-ctx.Done():
			cancel()
			<-finished
			return zero, ctx.Err()
		case <-tick.C:
			if e := archiveGuard(ctx, check); e != nil {
				cancel()
				<-finished
				return zero, e
			}
		}
	}
}

type policyVerificationRequest struct {
	Target     BackupPolicyVerificationTarget     `json:"target"`
	Intent     store.BackupPolicyCheckpointIntent `json:"intent"`
	DeadlineNS int64                              `json:"deadline_ns"`
}

func servePolicyOutcomeWorker(r coldWorkerRequest, out io.Writer, observe func(LocalBackupSource, domain.VmRecord) (policySourceObservation, error)) error {
	// Exact request shape: this private read-only scope cannot select upload,
	// definition, recovery, bytes or another worker capability.
	clean := coldWorkerRequest{Version: 1, Method: r.Method, PolicySource: r.PolicySource, PolicyVerification: r.PolicyVerification, VM: r.VM}
	if !reflect.DeepEqual(r, clean) {
		return fmt.Errorf("mixed policy worker capabilities")
	}
	response := coldWorkerResponse{Version: 1, OK: true}
	if r.Method == "policy-source-observe" {
		if r.PolicySource == nil || r.PolicyVerification != nil {
			return fmt.Errorf("policy source request invalid")
		}
		o, e := observe(*r.PolicySource, r.VM)
		if e != nil {
			return e
		}
		response.PolicySource = &o
	} else if r.Method == "policy-publication-verify" {
		if r.PolicySource != nil || r.PolicyVerification == nil || !reflect.DeepEqual(r.VM, domain.VmRecord{}) {
			return fmt.Errorf("policy verification request invalid")
		}
		proof, e := verifyPolicyTarget(*r.PolicyVerification)
		if e != nil {
			return e
		}
		response.PolicyPublication = &proof
	} else {
		return fmt.Errorf("unknown policy worker method")
	}
	return json.NewEncoder(out).Encode(response)
}

func decodePolicyJSON(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	d.UseNumber()
	if e := d.Decode(out); e != nil {
		return fmt.Errorf("invalid private policy response")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing private policy response")
	}
	return nil
}
func samePolicyJSON(a, b any) bool {
	left, e1 := json.Marshal(a)
	right, e2 := json.Marshal(b)
	if e1 != nil || e2 != nil {
		return false
	}
	var x, y any
	return decodePolicyJSON(left, &x) == nil && decodePolicyJSON(right, &y) == nil && reflect.DeepEqual(x, y)
}
func policyPKIFile(path string, private bool) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 1<<20 || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("policy verifier PKI unavailable/unsafe")
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil || resolved != path {
		return nil, fmt.Errorf("policy verifier PKI symlinked")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, fmt.Errorf("policy verifier PKI unavailable")
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(st, after) {
		return nil, fmt.Errorf("policy verifier PKI changed")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil || len(raw) > 1<<20 {
		return nil, fmt.Errorf("policy verifier PKI exceeds bound")
	}
	return raw, nil
}

// The worker owns all potentially blocking PKI/TLS/network IO. Its parent kills
// and reaps it on the original slot deadline, cancellation or guard failure.
func verifyPolicyTarget(r policyVerificationRequest) (store.BackupPolicyPublicationProof, error) {
	var zero store.BackupPolicyPublicationProof
	if r.Target.bind(r.Intent) != nil || r.DeadlineNS <= time.Now().UnixNano() {
		return zero, fmt.Errorf("policy verifier request outside intent/deadline")
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, r.DeadlineNS))
	defer cancel()
	ca, e := policyPKIFile(r.Target.CA, false)
	if e != nil {
		return zero, e
	}
	cert, e := policyPKIFile(r.Target.Certificate, false)
	if e != nil {
		return zero, e
	}
	key, e := policyPKIFile(r.Target.Key, true)
	if e != nil {
		return zero, e
	}
	leaf, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return zero, fmt.Errorf("policy verifier client PKI invalid")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return zero, fmt.Errorf("policy verifier CA invalid")
	}
	u, _ := url.Parse(r.Target.URL)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: u.Hostname(), RootCAs: roots, Certificates: []tls.Certificate{leaf}, NextProtos: []string{"http/1.1"}}
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || archiveHash(state.PeerCertificates[0].Raw) != r.Target.ServerCertificateSHA256 {
			return fmt.Errorf("policy verifier TLS pin differs")
		}
		return nil
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSClientConfig: cfg, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true, ForceAttemptHTTP2: false}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return zero, fmt.Errorf("policy verification nonce unavailable")
	}
	keyName, _ := store.BackupPolicyPublicationKey(r.Intent.Slot)
	job := archiveHash([]byte(keyName))
	freshNonce := hex.EncodeToString(nonce[:])
	started := time.Now()
	raw, _ := json.Marshal(map[string]any{"job": job, "nonce": freshNonce, "deadline_ns": r.DeadlineNS})
	u.Path = "/v1/checkpoints/verify"
	request, e := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(raw))
	if e != nil {
		return zero, fmt.Errorf("policy verification HTTP request invalid")
	}
	request.Header.Set("Content-Type", "application/json")
	response, e := client.Do(request)
	if e != nil {
		return zero, fmt.Errorf("policy verification TLS/HTTP unavailable")
	}
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	if e != nil || len(body) > 2<<20 || response.StatusCode != 200 || ctx.Err() != nil {
		return zero, fmt.Errorf("policy verification reply unavailable/oversized/expired")
	}
	var wire policyVerificationWire
	if decodePolicyJSON(body, &wire) != nil || wire.State != "verified" || wire.TargetHost != r.Target.TargetHost || wire.SourceBinding != r.Target.SourceBindingSHA256 {
		return zero, fmt.Errorf("policy verification receiver scope differs")
	}
	return wire.Verification.proof(r, job, freshNonce, started, time.Now())
}

type policyVerificationWire struct {
	State         string                  `json:"state"`
	TargetHost    string                  `json:"target_host"`
	SourceBinding string                  `json:"source_binding"`
	Verification  policyFreshVerification `json:"verification"`
}
type policyFreshVerification struct {
	Schema                int                 `json:"schema"`
	Nonce                 string              `json:"nonce"`
	DeadlineNS            int64               `json:"deadline_ns"`
	StartedNS             int64               `json:"started_at_ns"`
	VerifiedNS            int64               `json:"verified_at_ns"`
	Point                 policyVerifiedPoint `json:"point"`
	SnapshotSHA256        string              `json:"snapshot_sha256"`
	SnapshotBytes         int64               `json:"snapshot_bytes"`
	KeySHA256             string              `json:"publication_key_sha256"`
	ReceiptSHA256         string              `json:"publication_receipt_sha256"`
	CanonicalIntentSHA256 string              `json:"checkpoint_intent_sha256"` // Python digest; never compared to Go json.Marshal bytes.
	IntentJSON            string              `json:"checkpoint_intent_json"`
	IntentJSONSHA256      string              `json:"checkpoint_intent_json_sha256"`
	PolicyCompleted       *bool               `json:"policy_completed"`
	ExecutionGranted      *bool               `json:"execution_granted"`
}
type policyVerifiedPoint struct {
	ID                    string         `json:"point_id"`
	VMID                  string         `json:"vm_id"`
	UUID                  string         `json:"vm_uuid"`
	SourceNode            string         `json:"source_node"`
	SourceHost            string         `json:"source_host"`
	TargetHost            string         `json:"target_host"`
	Status                string         `json:"status"`
	PublicationVerified   bool           `json:"publication_verified"`
	Binding               string         `json:"binding_sha256"`
	PublishedBinding      string         `json:"published_binding_sha256"`
	CapturedAt            time.Time      `json:"vm_captured_at"`
	SnapshotAt            time.Time      `json:"cp_snapshot_started_at"`
	PublishedAt           time.Time      `json:"published_at"`
	CurrentTask           bool           `json:"current_task"`
	Held                  bool           `json:"held"`
	Referenced            bool           `json:"referenced"`
	Selected              bool           `json:"selected"`
	BytesReverified       bool           `json:"bytes_reverified"`
	CPSemanticsReverified bool           `json:"cp_semantics_reverified"`
	BackupID              string         `json:"backup_id"`
	VerifiedBytes         int64          `json:"verified_bytes"`
	LifecycleGranted      *bool          `json:"vm_lifecycle_granted"`
	SlotBindingVerified   bool           `json:"policy_slot_binding_verified"`
	SlotID                string         `json:"policy_slot_operation_id"`
	SlotKey               string         `json:"policy_slot_key"`
	PolicyHash            string         `json:"policy_hash"`
	OwnerVersion          int            `json:"checkpoint_owner_version"`
	OwnerState            domain.VmState `json:"checkpoint_owner_state"`
	CaptureVersion        int            `json:"capture_source_version"`
	PolicyCompleted       *bool          `json:"policy_completed"`
	FreshOwnerRequired    bool           `json:"fresh_owner_required"`
}

func policyFalse(b *bool) bool { return b != nil && !*b }
func (v policyFreshVerification) proof(r policyVerificationRequest, job, nonce string, started, now time.Time) (store.BackupPolicyPublicationProof, error) {
	var zero store.BackupPolicyPublicationProof
	p := v.Point
	t := r.Target
	i := r.Intent
	if v.Schema != 2 || v.Nonce != nonce || v.DeadlineNS != r.DeadlineNS || v.StartedNS < started.UnixNano() || v.VerifiedNS < v.StartedNS || v.VerifiedNS > now.UnixNano() || v.VerifiedNS > r.DeadlineNS || v.KeySHA256 != job || v.SnapshotBytes > p.VerifiedBytes || !policyFalse(v.PolicyCompleted) || !policyFalse(v.ExecutionGranted) || !policyDigest.MatchString(v.CanonicalIntentSHA256) || len(v.IntentJSON) == 0 || len(v.IntentJSON) > 1<<20 || archiveHash([]byte(v.IntentJSON)) != v.IntentJSONSHA256 {
		return zero, fmt.Errorf("fresh policy verification time/nonce/journal binding differs")
	}
	var actual store.BackupPolicyCheckpointIntent
	if decodePolicyJSON([]byte(v.IntentJSON), &actual) != nil || !samePolicyJSON(actual, i) {
		return zero, fmt.Errorf("fresh CP journal differs from full original Go intent")
	}
	if p.ID != "published-"+job || p.VMID != t.VMID || p.UUID != t.VMUUID || p.SourceNode != t.SourceNode || p.SourceHost != t.SourceHost || p.TargetHost != t.TargetHost || p.Status != "complete" || !p.PublicationVerified || p.Binding != t.SourceBindingSHA256 || p.PublishedBinding != t.SourceBindingSHA256 || !p.BytesReverified || !p.CPSemanticsReverified || p.BackupID != i.CaptureID || p.VerifiedBytes <= 0 || p.VerifiedBytes > t.MaxBytes || !policyFalse(p.LifecycleGranted) || !p.SlotBindingVerified || p.SlotID != t.SlotOperationID || p.SlotKey != t.SlotKey || p.PolicyHash != t.PolicyHash || p.OwnerVersion != i.Owner.Version || p.OwnerState != i.Owner.State || p.CaptureVersion != i.Receipt.SourceVersion || !policyFalse(p.PolicyCompleted) || !p.FreshOwnerRequired {
		return zero, fmt.Errorf("fresh policy point/capture/owner differs")
	}
	proof := store.BackupPolicyPublicationProof{Schema: 1, Intent: i, SourceBindingSHA256: t.SourceBindingSHA256, SnapshotSHA256: v.SnapshotSHA256, SnapshotBytes: v.SnapshotBytes, TargetHost: t.TargetHost, PublicationKeySHA256: job, PublicationReceiptSHA256: v.ReceiptSHA256, VMCapturedAt: p.CapturedAt, SnapshotStartedAt: p.SnapshotAt, PublishedAt: p.PublishedAt, VerifiedAt: time.Unix(0, v.VerifiedNS).UTC()}
	return proof, validateNativePolicyProof(t, i, proof, now)
}
func validateNativePolicyProof(t BackupPolicyVerificationTarget, i store.BackupPolicyCheckpointIntent, p store.BackupPolicyPublicationProof, now time.Time) error {
	key, _ := store.BackupPolicyPublicationKey(i.Slot)
	if t.bind(i) != nil || p.Schema != 1 || !samePolicyJSON(p.Intent, i) || p.SourceBindingSHA256 != t.SourceBindingSHA256 || p.TargetHost != t.TargetHost || p.PublicationKeySHA256 != archiveHash([]byte(key)) || !policyDigest.MatchString(p.SnapshotSHA256) || !policyDigest.MatchString(p.PublicationReceiptSHA256) || p.SnapshotBytes <= 0 || p.SnapshotBytes > 128<<30 || p.SnapshotBytes > t.MaxBytes || p.VMCapturedAt.IsZero() || p.SnapshotStartedAt.Before(p.VMCapturedAt) || p.PublishedAt.Before(p.SnapshotStartedAt) || p.VerifiedAt.Before(p.PublishedAt) || p.VerifiedAt.After(now) {
		return fmt.Errorf("native policy publication proof differs")
	}
	return nil
}

var _ executor.BackupPolicyOutcomeProvider = (*nativePolicyOutcomeProvider)(nil)
var _ executor.BackupPolicyOutcomeLease = (*nativePolicyOutcomeLease)(nil)
