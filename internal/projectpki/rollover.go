//go:build go1.27

package projectpki

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/fssecure"
)

const managedRootLife = 10 * 365 * 24 * time.Hour

type rootFence struct {
	CA         string `json:"ca_sha256"`
	Generation string `json:"first_generation"`
	Epoch      uint64 `json:"root_epoch"`
}

type rolloverReceipt struct {
	Old   string `json:"old_ca_sha256"`
	New   string `json:"new_ca_sha256"`
	Trust string `json:"dual_trust_sha256"`
	Epoch uint64 `json:"root_epoch"`
}

func generationNumber(name string) (int, error) {
	if !generationName.MatchString(name) {
		return 0, errors.New("invalid PKI generation")
	}
	return strconv.Atoi(strings.TrimPrefix(name, "generation-"))
}

func (f rootFence) valid() bool {
	_, err := generationNumber(f.Generation)
	return validFingerprint(f.CA) && f.Epoch > 1 && err == nil
}

func readRootFence(private string) (rootFence, error) {
	var fence rootFence
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(private, "pki.root-fence"))
	if errors.Is(err, os.ErrNotExist) {
		return fence, nil
	}
	if err != nil {
		return fence, err
	}
	if json.Unmarshal(raw, &fence) != nil || !fence.valid() {
		return rootFence{}, errors.New("invalid PKI root fence")
	}
	return fence, nil
}

func checkRootFence(fence rootFence, state projectState, generation string) error {
	if fence.Epoch == 0 && state.RootEpoch == 0 {
		return nil
	}
	got, e1 := generationNumber(generation)
	minimum, e2 := generationNumber(fence.Generation)
	if !fence.valid() || e1 != nil || e2 != nil || got < minimum || fence.CA != state.CAFingerprint || fence.Epoch != state.RootEpoch {
		return errors.New("project CA or certificate generation is behind the root fence")
	}
	return nil
}

func checkActiveRoot(private string, state projectState, generation string) error {
	fence, err := readRootFence(private)
	if err != nil {
		return err
	}
	return checkRootFence(fence, state, generation)
}

func writeRootFence(private string, fence rootFence) error {
	raw, err := json.Marshal(fence)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(private, ".pki-root-fence-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(raw)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(private, "pki.root-fence")); err != nil {
		return err
	}
	return syncDirectory(private)
}

func readManagedPKI(dir string, private string) (projectState, string, *x509.Certificate, error) {
	var state projectState
	if err := trustedDirectory(dir); err != nil {
		return state, "", nil, err
	}
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return state, "", nil, err
	}
	project := filepath.Base(filepath.Dir(private))
	if json.Unmarshal(raw, &state) != nil || state.Project != project || state.Mode != "managed" || !state.validIdentity() || len(state.IPs) < 1 || len(state.IPs) > 2 {
		return state, "", nil, errors.New("rollover requires an initialized managed project")
	}
	marker, err := fssecure.ReadOwnerOnlyFile(filepath.Join(private, "pki.initialized"))
	if err != nil || string(marker) != project+"\n" {
		return state, "", nil, errors.New("project PKI marker differs")
	}
	profile, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "tls-profile.json"))
	if err != nil || string(profile) != state.profile() {
		return state, "", nil, errors.New("project TLS profile differs")
	}
	caDir := filepath.Join(dir, "ca")
	ca, err := parseRoot(filepath.Join(caDir, "root.pem"))
	if err != nil || rootFingerprint(ca) != state.CAFingerprint {
		return state, "", nil, errors.New("pinned project CA unavailable")
	}
	if err := checkKey(filepath.Join(caDir, "root.key"), ca); err != nil {
		return state, "", nil, err
	}
	current, err := currentGeneration(dir)
	return state, filepath.Base(current), ca, err
}

func rolloverDir(private, old string) string {
	return filepath.Join(private, "pki-rollover-"+old)
}

func readRollover(dir, old string) (rolloverReceipt, error) {
	var r rolloverReceipt
	if err := trustedDirectory(dir); err != nil {
		return r, err
	}
	raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "intent.json"))
	if err != nil {
		return r, err
	}
	if json.Unmarshal(raw, &r) != nil || r.Old != old || r.New == old || r.Epoch < 2 || !validFingerprint(r.New) || !validFingerprint(r.Trust) {
		return r, errors.New("invalid root rollover receipt")
	}
	ca, err := parseRoot(filepath.Join(dir, "next", "ca", "root.pem"))
	if err != nil || rootFingerprint(ca) != r.New {
		return r, errors.New("rollover candidate CA differs")
	}
	if err := checkKey(filepath.Join(dir, "next", "ca", "root.key"), ca); err != nil {
		return r, err
	}
	raw, err = fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "dual.pem"))
	if err != nil || fileDigest(raw) != r.Trust {
		return r, errors.New("rollover dual trust differs")
	}
	return r, nil
}

func writeJSON(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return createPrivateFile(path, raw)
}

// PrepareRootRollover can run while the owner serves the old root. Its only
// published result is a candidate and a public bundle, selected together.
func PrepareRootRollover(root, expected string, dueOnly bool, now time.Time) (*rolloverReceipt, error) {
	private, err := adoptionPrivate(root)
	if err != nil {
		return nil, err
	}
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return nil, err
	}
	defer unlock()
	active := filepath.Join(private, "pki")
	state, generation, ca, err := readManagedPKI(active, private)
	if err != nil {
		return nil, err
	}
	if err := checkActiveRoot(private, state, generation); err != nil {
		return nil, err
	}
	if expected != "" && state.CAFingerprint != expected {
		return nil, errors.New("current CA changed since rollover intent")
	}
	dir := rolloverDir(private, state.CAFingerprint)
	if _, err := os.Lstat(dir); err == nil {
		r, err := readRollover(dir, state.CAFingerprint)
		return &r, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if dueOnly && ca.NotAfter.After(now.Add(leafLife+renewalWindow)) {
		return nil, nil
	}
	if !now.Before(ca.NotAfter) {
		return nil, errors.New("current CA expired before trust publication")
	}

	build, err := os.MkdirTemp(private, ".pki-rollover-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(build) // unpublished and never referenced by the owner
	next := filepath.Join(build, "next")
	if err := newDirectory(next); err != nil {
		return nil, err
	}
	nextCA := filepath.Join(next, "ca")
	if err := createRootWithLifetime(nextCA, "Clavirt "+state.Project+" ML-DSA-65 CA", now, managedRootLife); err != nil {
		return nil, err
	}
	nextCert, err := parseRoot(filepath.Join(nextCA, "root.pem"))
	if err != nil {
		return nil, err
	}
	oldPEM, err := fssecure.ReadOwnerOnlyFile(filepath.Join(active, "ca", "root.pem"))
	if err != nil {
		return nil, err
	}
	newPEM, err := fssecure.ReadOwnerOnlyFile(filepath.Join(nextCA, "root.pem"))
	if err != nil {
		return nil, err
	}
	bundle := bytes.Join([][]byte{oldPEM, newPEM}, nil)
	epoch := max(uint64(1), state.RootEpoch) + 1
	r := rolloverReceipt{state.CAFingerprint, rootFingerprint(nextCert), fileDigest(bundle), epoch}
	if err := createPrivateFile(filepath.Join(build, "dual.pem"), bundle); err != nil {
		return nil, err
	}
	if err := writeJSON(filepath.Join(build, "intent.json"), r); err != nil {
		return nil, err
	}
	if err := os.Rename(build, dir); err != nil {
		return nil, err
	}
	return &r, syncDirectory(private)
}

func prepareRolloverLeaves(dir string, state projectState, generation string, now time.Time) error {
	next := filepath.Join(dir, "next")
	build, err := os.MkdirTemp(dir, ".leaves-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(build)
	target := filepath.Join(next, generation)
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		leaf := filepath.Join(build, generation)
		caDir := filepath.Join(next, "ca")
		ca, err := parseRoot(filepath.Join(caDir, "root.pem"))
		if err != nil {
			return err
		}
		if err := newDirectory(leaf); err != nil {
			return err
		}
		if err := issueGeneration(leaf, state, caDir, ca, now); err != nil {
			return err
		}
		if err := os.Rename(leaf, target); err != nil {
			return err
		}
		if err := syncDirectory(next); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for _, item := range []struct {
		name string
		data []byte
	}{{"tls-profile.json", []byte(state.profile())}, {"state.json", mustStateJSON(state)}} {
		p := filepath.Join(next, item.name)
		if err := createPrivateFile(p, item.data); err != nil {
			old, readErr := fssecure.ReadOwnerOnlyFile(p)
			if !errors.Is(err, os.ErrExist) || readErr != nil || !bytes.Equal(old, item.data) {
				return err
			}
		}
	}
	// The old owner may have renewed after an interrupted pre-commit
	// activation. Select the latest complete candidate generation.
	link := filepath.Join(build, "current")
	if err := os.Symlink(generation, link); err != nil {
		return err
	}
	if err := os.Rename(link, filepath.Join(next, "current")); err != nil {
		return err
	}
	return syncDirectory(next)
}

func mustStateJSON(state projectState) []byte {
	raw, _ := json.Marshal(state) // projectState contains only JSON primitives
	return raw
}

func activateRootRollover(root string, want rolloverReceipt, now time.Time) error {
	private, err := adoptionPrivate(root)
	if err != nil {
		return err
	}
	if !validFingerprint(want.Old) || !validFingerprint(want.New) || !validFingerprint(want.Trust) {
		return errors.New("activation requires the exact old CA, new CA and dual trust pins")
	}
	ownerUnlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "project.db.owner.lock"))
	if err != nil {
		return err
	}
	defer ownerUnlock()
	unlock, err := fssecure.LockOwnerOnlyFile(filepath.Join(private, "pki.lock"))
	if err != nil {
		return err
	}
	defer unlock()

	active := filepath.Join(private, "pki")
	dir := rolloverDir(private, want.Old)
	next := filepath.Join(dir, "next")
	previous := filepath.Join(dir, "previous")
	fence, err := readRootFence(private)
	if err != nil {
		return err
	}
	if fence.CA == want.New {
		state, generation, _, activeErr := readManagedPKI(active, private)
		if activeErr == nil && checkRootFence(fence, state, generation) == nil {
			// Use the persisted receipt rather than the now-selected next directory.
			raw, err := fssecure.ReadOwnerOnlyFile(filepath.Join(dir, "intent.json"))
			var r rolloverReceipt
			if err != nil || json.Unmarshal(raw, &r) != nil || r.Old != want.Old || r.New != want.New || r.Trust != want.Trust || r.Epoch != fence.Epoch {
				return errors.New("committed root rollover receipt differs")
			}
			return nil
		}
	}
	r, err := readRollover(dir, want.Old)
	if err != nil {
		return err
	}
	if r.New != want.New || r.Trust != want.Trust {
		return errors.New("root rollover approval pins differ")
	}

	if fence.CA != r.New {
		state, current, _, err := readManagedPKI(active, private)
		if err != nil {
			return err
		}
		if state.CAFingerprint != r.Old || r.Epoch != max(uint64(1), state.RootEpoch)+1 {
			return errors.New("rollover does not follow the active CA")
		}
		if err := checkRootFence(fence, state, current); err != nil {
			return err
		}
		n, err := generationNumber(current)
		if err != nil || n >= 1000000000 {
			return errors.New("invalid PKI generation counter")
		}
		generation := fmt.Sprintf("generation-%d", n+1)
		state.CAFingerprint, state.RootEpoch = r.New, r.Epoch
		if err := prepareRolloverLeaves(dir, state, generation, now); err != nil {
			return err
		}
		fence = rootFence{r.New, generation, r.Epoch}
		if err := verifyRolloverTree(next, private, fence, now); err != nil {
			return err
		}
		// Commit point. Runtime cannot read the old CA from here onwards.
		if err := writeRootFence(private, fence); err != nil {
			return err
		}
	}
	if fence.Epoch != r.Epoch {
		return errors.New("rollover epoch differs from the committed fence")
	}
	if err := verifyRolloverTree(next, private, fence, now); err != nil {
		return err
	}
	if _, err := os.Lstat(active); err == nil {
		state, _, _, err := readManagedPKI(active, private)
		if err != nil || state.CAFingerprint != r.Old {
			return errors.New("unexpected project PKI during rollover")
		}
		if _, err := os.Lstat(previous); !errors.Is(err, os.ErrNotExist) {
			return errors.New("previous root already retained")
		}
		if err := os.Rename(active, previous); err != nil {
			return err
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
		if err := syncDirectory(private); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if err := trustedDirectory(previous); err != nil {
		return errors.New("missing retained root in interrupted rollover")
	}
	if err := os.Rename(next, active); err != nil {
		return err
	}
	if err := syncDirectory(private); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func verifyRolloverTree(tree, private string, fence rootFence, now time.Time) error {
	state, generation, ca, err := readManagedPKI(tree, private)
	if err != nil {
		return err
	}
	if err := checkRootFence(fence, state, generation); err != nil {
		return err
	}
	for i := range state.IPs {
		if err := checkEndpoint(filepath.Join(tree, generation, fmt.Sprintf("api-%d", i+1)), state.identity(i), ca, now); err != nil {
			return err
		}
	}
	return nil
}

func RunRollover(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("pki-rollover", flag.ContinueOnError)
	f.SetOutput(stderr)
	root := f.String("project-root", "", "canonical project storage root")
	phase := f.String("phase", "", "prepare or activate")
	old := f.String("expect-old-ca", "", "current CA fingerprint at preparation")
	next := f.String("expect-new-ca", "", "prepared CA fingerprint")
	trust := f.String("expect-dual-trust", "", "verified client dual trust bundle SHA256")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !validFingerprint(*old) {
		return errors.New("expected exact current CA fingerprint")
	}
	now := time.Now().UTC()
	switch *phase {
	case "prepare":
		if *next != "" || *trust != "" {
			return errors.New("prepare does not accept activation pins")
		}
		r, err := PrepareRootRollover(*root, *old, false, now)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(r)
	case "activate":
		return activateRootRollover(*root, rolloverReceipt{Old: *old, New: *next, Trust: *trust}, now)
	default:
		return errors.New("expected prepare or activate phase")
	}
}
