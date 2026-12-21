//go:build linux

package securitygroup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type kernelTransport interface {
	Snapshot(context.Context, *os.File) ([]byte, bool, error)
	Apply(context.Context, *os.File, string) error
}

// Kernel is a namespace-pinned local nft runtime. It is not a journal or an API.
// Its caller MUST bind Guard to VM identity + all original journal fences, and
// Dispatch to the durable one-shot CAS. Neither callback may be client proof.
// The private daemon profile may wire it; construction never changes rules.
type Kernel struct {
	namespace         uint64
	lockPath          string
	transport         kernelTransport
	projectRouteTable string
}

func currentKernelNamespace() (uint64, error) {
	f, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return 0, err
	}
	s, ok := f.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("kernel namespace identity unavailable")
	}
	return s.Ino, nil
}

// NewKernel uses one fixed mutex path per network namespace across all DBs/CPs.
// The installed nft must be root-owned/non-writable and match an operator pin.
func NewKernel(namespace uint64, nftPath, nftSHA256 string) (*Kernel, error) {
	n, err := currentKernelNamespace()
	if err != nil || namespace == 0 || n != namespace {
		return nil, fmt.Errorf("kernel namespace differs")
	}
	if os.Geteuid() != 0 || (nftPath != "/usr/sbin/nft" && nftPath != "/usr/bin/nft") || len(nftSHA256) != 64 {
		return nil, fmt.Errorf("root and pinned absolute nft required")
	}
	t := &nativeKernelTransport{namespace: namespace, path: nftPath, sha: nftSHA256}
	if err = t.guard(); err != nil {
		return nil, err
	}
	return &Kernel{namespace: namespace, lockPath: fmt.Sprintf("/run/lock/clavirt-sg-%d.lock", namespace), transport: t}, nil
}

// NewScopedProjectKernel binds one project authority's firewall tables while
// retaining the network namespace mutex used by every local project writer.
func NewScopedProjectKernel(namespace uint64, nftPath, nftSHA256, authority string) (*Kernel, error) {
	if _, err := hex.DecodeString(authority); err != nil || len(authority) != 64 || strings.ToLower(authority) != authority {
		return nil, fmt.Errorf("invalid project table authority")
	}
	k, err := NewKernel(namespace, nftPath, nftSHA256)
	if err != nil {
		return nil, err
	}
	k.projectRouteTable = projectRouteTable + "_" + authority
	return k, nil
}

func (k *Kernel) ProjectRouteTable() string {
	if k.projectRouteTable != "" {
		return k.projectRouteTable
	}
	return projectRouteTable
}

func openKernelLock(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || s.Nlink != 1 || s.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, fmt.Errorf("unsafe kernel mutex")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("original kernel process still owns mutex: %w", err)
	}
	return f, nil
}

func (k *Kernel) lock() (*os.File, error) {
	if k == nil || k.transport == nil || !filepath.IsAbs(k.lockPath) {
		return nil, fmt.Errorf("kernel runtime missing")
	}
	n, err := currentKernelNamespace()
	if err != nil || n != k.namespace {
		return nil, fmt.Errorf("kernel namespace changed")
	}
	return openKernelLock(k.lockPath)
}

func kernelPlans(before *Plan, desired Plan) (*KernelView, KernelView, error) {
	d, err := ExpectedKernelView(desired)
	if err != nil {
		return nil, d, err
	}
	var b *KernelView
	if before != nil {
		v, err := ExpectedKernelView(*before)
		if err != nil {
			return nil, d, err
		}
		b = &v
	}
	return b, d, nil
}

func (k *Kernel) inspect(ctx context.Context, lock *os.File, before *KernelView, desired KernelView) (KernelObservation, error) {
	out := KernelObservation{State: "unknown", Namespace: k.namespace}
	raw, absent, err := k.transport.Snapshot(ctx, lock)
	if err != nil {
		return out, err
	}
	out.Absent = absent
	if absent {
		if before == nil {
			out.State = "before"
		}
		return out, nil
	}
	actual, err := ParseKernelView(raw)
	if err != nil {
		return out, err
	}
	sum := sha256.Sum256(canonicalJSON(actual))
	out.ViewSHA256 = hex.EncodeToString(sum[:])
	if sameKernelView(actual, desired) {
		out.State = "desired"
	} else if before != nil && sameKernelView(actual, *before) {
		out.State = "before"
	}
	return out, nil
}

// Observe never writes rules. It holds the inherited-child mutex and validates
// authority before and after reading; callers retain journal fences on unknown.
func (k *Kernel) Observe(ctx context.Context, before *Plan, desired Plan, guard func() error) (KernelObservation, error) {
	var out KernelObservation
	if guard == nil {
		return out, fmt.Errorf("server authority guard required")
	}
	b, d, err := kernelPlans(before, desired)
	if err != nil {
		return out, err
	}
	lock, err := k.lock()
	if err != nil {
		return out, err
	}
	defer lock.Close()
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	out, err = k.inspect(ctx, lock, b, d)
	if err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return KernelObservation{State: "unknown"}, err
	}
	if err = ctx.Err(); err != nil {
		return KernelObservation{State: "unknown", Namespace: k.namespace}, err
	}
	return out, nil
}

// Apply requires the whole old table (or proven absence), then calls the durable
// dispatch CAS exactly once before any write. Errors after dispatch are unknown
// outcomes: observe the ORIGINAL intent, never invoke Apply as a blind retry.
func (k *Kernel) Apply(ctx context.Context, before *Plan, desired Plan, guard, dispatch func() error) (KernelObservation, error) {
	var out KernelObservation
	if guard == nil || dispatch == nil {
		return out, fmt.Errorf("server authority and durable dispatch callbacks required")
	}
	b, d, err := kernelPlans(before, desired)
	if err != nil {
		return out, err
	}
	lock, err := k.lock()
	if err != nil {
		return out, err
	}
	defer lock.Close()
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = guard(); err != nil {
		return out, err
	}
	out, err = k.inspect(ctx, lock, b, d)
	if err != nil {
		return out, err
	}
	// A policy no-op may match both views. The original journal CAS still owns
	// the attempt; accepting the desired view alone never authorizes a write.
	oldMatches := out.State == "before" || (b != nil && sameKernelView(*b, d) && out.State == "desired")
	if !oldMatches {
		return out, fmt.Errorf("kernel old table differs; preserve original state")
	}
	if err = guard(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = dispatch(); err != nil {
		return out, err
	}
	unknown := KernelObservation{State: "unknown", Namespace: k.namespace}
	if err = k.transport.Apply(ctx, lock, desired.NFT); err != nil {
		return unknown, fmt.Errorf("kernel outcome unknown after dispatch: %w", err)
	}
	if err = guard(); err != nil {
		return unknown, err
	}
	out, err = k.inspect(ctx, lock, b, d)
	if err != nil {
		return unknown, err
	}
	if out.State != "desired" {
		return unknown, fmt.Errorf("kernel postcondition differs; observe original intent")
	}
	if err = guard(); err != nil {
		return unknown, err
	}
	if err = ctx.Err(); err != nil {
		return unknown, err
	}
	return out, nil
}

type nativeKernelTransport struct {
	namespace uint64
	path, sha string
}

func (t *nativeKernelTransport) guard() error {
	n, err := currentKernelNamespace()
	if err != nil || n != t.namespace {
		return fmt.Errorf("nft namespace differs")
	}
	f, err := os.Open(t.path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || s.Uid != 0 || st.Mode().Perm()&0022 != 0 || st.Size() > 64<<20 {
		return fmt.Errorf("unsafe nft executable")
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != t.sha {
		return fmt.Errorf("nft executable pin differs")
	}
	return nil
}

type boundedKernelOutput struct {
	bytes.Buffer
	max int
}

func (b *boundedKernelOutput) Write(p []byte) (int, error) {
	if len(p) > b.max-b.Len() {
		return 0, fmt.Errorf("nft output exceeds bound")
	}
	return b.Buffer.Write(p)
}
func (t *nativeKernelTransport) run(ctx context.Context, lock *os.File, input string, args ...string) ([]byte, error) {
	if lock == nil {
		return nil, fmt.Errorf("nft requires inherited mutex")
	}
	if err := t.guard(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.path, args...)
	cmd.ExtraFiles = []*os.File{lock}
	cmd.Stdin = strings.NewReader(input)
	out := &boundedKernelOutput{max: MaxKernelJSON}
	stderr := &boundedKernelOutput{max: 64 << 10}
	cmd.Stdout = out
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		text := stderr.String()
		if len(text) > 4096 {
			text = text[:4096]
		}
		return nil, fmt.Errorf("nft command failed: %w: %s", err, text)
	}
	return out.Bytes(), nil
}
func (t *nativeKernelTransport) Snapshot(ctx context.Context, lock *os.File) ([]byte, bool, error) {
	return t.snapshotTable(ctx, lock, Table)
}

func (t *nativeKernelTransport) snapshotTable(ctx context.Context, lock *os.File, table string) ([]byte, bool, error) {
	raw, err := t.run(ctx, lock, "", "-j", "list", "tables")
	if err != nil {
		return nil, false, err
	}
	found, err := namedKernelTablePresent(raw, "netdev", table)
	if err != nil {
		return nil, false, err
	}
	if !found {
		return nil, true, nil
	}
	raw, err = t.run(ctx, lock, "", "-j", "list", "table", "netdev", table)
	return raw, false, err
}
func ownedKernelTablePresent(raw []byte) (bool, error) {
	return namedKernelTablePresent(raw, "netdev", Table)
}

func namedKernelTablePresent(raw []byte, family, name string) (bool, error) {
	objects, err := kernelObjects(raw)
	if err != nil {
		return false, err
	}
	found := false
	for _, obj := range objects {
		if len(obj) != 1 {
			return false, fmt.Errorf("invalid table inventory")
		}
		for kind, data := range obj {
			if kind == "metainfo" {
				if err := kernelMeta(data); err != nil {
					return false, err
				}
				continue
			}
			if kind != "table" {
				return false, fmt.Errorf("unknown table inventory object")
			}
			var entry struct{ Family, Name string }
			if err = json.Unmarshal(data, &entry); err != nil {
				return false, err
			}
			if entry.Family == "" || entry.Name == "" {
				return false, fmt.Errorf("incomplete table inventory")
			}
			if entry.Family == family && entry.Name == name {
				if found {
					return false, fmt.Errorf("duplicate owned table")
				}
				found = true
			}
		}
	}
	return found, nil
}
func (t *nativeKernelTransport) Apply(ctx context.Context, lock *os.File, text string) error {
	_, err := t.run(ctx, lock, text, "-f", "-")
	return err
}

// KernelMutexPath is receipt metadata for explicit owned-namespace lab cleanup.
// Production callers must not unlink a live namespace's mutex.
func (k *Kernel) KernelMutexPath() string { return k.lockPath }
func KernelNamespaceID() (uint64, error)  { return currentKernelNamespace() }

// WithPolicy holds the same process mutex as Apply/Observe through a native
// effect and journal commit. Nil policy is allowed only for a server-authorized
// close operation; it grants no opening or rule mutation by itself.
func (k *Kernel) WithPolicy(ctx context.Context, plan *Plan, guard func() error, run func(*os.File) error) error {
	return k.WithPolicyCommit(ctx, plan, guard, run, func() error { return nil })
}

// WithPolicyCommit validates policy and authority after the effect, then
// commits the journal while still holding the lease. No guard runs after a
// successful terminal commit: the original active fence has then been released.
func (k *Kernel) WithPolicyCommit(ctx context.Context, plan *Plan, guard func() error, run func(*os.File) error, commit func() error) error {
	if commit == nil {
		return fmt.Errorf("native policy commit missing")
	}
	lock, err := k.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = k.WithInheritedPolicy(ctx, lock, plan, guard, run); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = guard(); err != nil {
		return err
	}
	return commit()
}

// WithInheritedPolicy validates the exact inherited mutex FD. A worker must
// retain this descriptor until its RPC/witness completes, even if parent dies.
func (k *Kernel) WithInheritedPolicy(ctx context.Context, lock *os.File, plan *Plan, guard func() error, run func(*os.File) error) error {
	if k == nil || k.transport == nil || lock == nil || guard == nil || run == nil {
		return fmt.Errorf("native policy lease missing")
	}
	ns, err := currentKernelNamespace()
	if err != nil || ns != k.namespace {
		return fmt.Errorf("native policy namespace differs")
	}
	st, err := lock.Stat()
	if err != nil {
		return err
	}
	path, err := os.Lstat(k.lockPath)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(st, path) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || sys.Uid != uint32(os.Geteuid()) || sys.Nlink != 1 {
		return fmt.Errorf("native policy mutex identity differs")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("native policy process mutex held: %w", err)
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		if plan != nil {
			desired, err := ExpectedKernelView(*plan)
			if err != nil {
				return err
			}
			o, err := k.inspect(ctx, lock, nil, desired)
			if err != nil {
				return err
			}
			if o.State != "desired" {
				return fmt.Errorf("native port policy is not observed desired")
			}
		}
		return guard()
	}
	if err = check(); err != nil {
		return err
	}
	if err = run(lock); err != nil {
		return err
	}
	return check()
}
