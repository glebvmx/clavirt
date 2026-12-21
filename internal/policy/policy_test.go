package policy_test

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

type goldenCase struct {
	policy.Case
	LegacyExpectCode domain.Code `json:"legacy_expect_code"`
}

func loadCases(t *testing.T) []goldenCase {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	path := filepath.Join(filepath.Dir(thisFile), "..", "..", "contracts", "fixtures", "policy_cases.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	var cases []goldenCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("json: %v", err)
	}
	if len(cases) < 30 {
		t.Fatalf("expected expanded matrix, got %d cases", len(cases))
	}
	return cases
}

func codeOf(t *testing.T, err error) domain.Code {
	t.Helper()
	if err == nil {
		return domain.CodeOK
	}
	pe, ok := err.(*policy.Error)
	if !ok {
		t.Fatalf("unexpected error type %T", err)
	}
	return pe.Code
}

func TestGoldenPolicyCases(t *testing.T) {
	for _, c := range loadCases(t) {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			got := codeOf(t, policy.EvalCase(c.Case))
			if got != c.ExpectCode {
				t.Fatalf("got %s want %s", got, c.ExpectCode)
			}
		})
	}
}

func TestRetentionConstantImmutable(t *testing.T) {
	want := 86_400
	if domain.QuarantineRetentionSeconds != want {
		t.Fatalf("retention=%d want %d", domain.QuarantineRetentionSeconds, want)
	}
	p := policy.New(func() float64 { return 0 })
	if int(p.RetentionSeconds) != want {
		t.Fatalf("policy retention=%v", p.RetentionSeconds)
	}
}

func TestGCUnknownClockNaNFailClosed(t *testing.T) {
	started := 1.0
	vm := domain.VmRecord{
		VmID: "v1", Name: "a", State: domain.VmQuarantined,
		QuarantineStartedAt: &started,
	}
	p := policy.New(func() float64 { return math.NaN() })
	err := p.AssertCanGC(vm)
	if codeOf(t, err) != domain.CodeUnknownState {
		t.Fatalf("err=%v", err)
	}
}

func TestSharedBaseDeleteDenied(t *testing.T) {
	vm := domain.VmRecord{
		VmID: "v1", Name: "a", State: domain.VmStopped,
		Volumes: []domain.Volume{{
			VolumeID: "base1", Path: "/ssd/base/sha256/x/image.qcow2", Kind: "base",
		}},
	}
	p := policy.New(func() float64 { return 0 })
	err := p.AssertCanDeleteVolume(vm, "base1")
	if codeOf(t, err) != domain.CodePolicyDeny {
		t.Fatalf("err=%v", err)
	}
}

func TestGCRetainKeepsUnknownKindRecords(t *testing.T) {
	vols := []domain.Volume{
		{VolumeID: "g", Kind: "generation"},
		{VolumeID: "u", Kind: "future_kind"},
		{VolumeID: "m", Kind: ""},
		{VolumeID: "d", Kind: "data"},
	}
	retain := policy.GCRetainVolumes(vols)
	erase := policy.GCEraseVolumes(vols)
	if len(erase) != 1 || erase[0].VolumeID != "g" {
		t.Fatalf("erase=%+v", erase)
	}
	got := map[string]struct{}{}
	for _, v := range retain {
		got[v.VolumeID] = struct{}{}
	}
	for _, id := range []string{"u", "m", "d"} {
		if _, ok := got[id]; !ok {
			t.Fatalf("retain missing %s: %+v", id, retain)
		}
	}
}

func TestGCUnknownKindDenies(t *testing.T) {
	started := 1.0
	vm := domain.VmRecord{
		VmID: "v1", Name: "a", State: domain.VmQuarantined,
		QuarantineStartedAt: &started,
		Volumes: []domain.Volume{
			{VolumeID: "g", Kind: "generation", OwnerVmID: "v1"},
			{VolumeID: "u", Kind: "future_kind", OwnerVmID: "v1"},
		},
	}
	p := policy.New(func() float64 { return started + domain.QuarantineRetentionSeconds })
	err := p.AssertCanGC(vm)
	if codeOf(t, err) != domain.CodeUnknownState {
		t.Fatalf("err=%v", err)
	}
}

func TestGCErasableMissingOwnerDenies(t *testing.T) {
	started := 1.0
	vm := domain.VmRecord{
		VmID: "v1", Name: "a", State: domain.VmQuarantined,
		QuarantineStartedAt: &started,
		Volumes: []domain.Volume{
			{VolumeID: "g", Kind: "generation"}, // empty owner
		},
	}
	p := policy.New(func() float64 { return started + domain.QuarantineRetentionSeconds })
	err := p.AssertCanGC(vm)
	if codeOf(t, err) != domain.CodeOwnership {
		t.Fatalf("err=%v", err)
	}
}
