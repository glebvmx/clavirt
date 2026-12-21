package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebvmx/clavirt/internal/apiclient"
)

func TestCLIUsageShowsProductName(t *testing.T) {
	oldArgs, oldErr := os.Args, os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"clavirtctl"}
	os.Stderr = w
	code := run(nil)
	_ = w.Close()
	os.Args, os.Stderr = oldArgs, oldErr
	body, _ := io.ReadAll(r)
	_ = r.Close()
	if code != 2 {
		t.Fatalf("exit %d want 2", code)
	}
	if !strings.Contains(string(body), "usage: clavirtctl ") {
		t.Fatalf("usage missing clavirtctl: %q", body)
	}
}

func TestCLIGetAndExitCodes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/vms/"):
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"vm":{"vm_id":"x","name":"n","state":"active"}}`))
		case r.Method == "POST" && r.URL.Path == "/v1/vms/x/unprotect":
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"operation":{"status":"failed","error_code":"policy_deny"}}`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"route"}}`))
		}
	}))
	defer srv.Close()

	code := run([]string{"--base-url", srv.URL, "get", "x"})
	if code != 0 {
		t.Fatalf("get exit %d", code)
	}
	code = run([]string{"--base-url", srv.URL, "unprotect", "x"})
	if code != 1 {
		t.Fatalf("unprotect exit %d want 1", code)
	}
}

func TestCLITokenFileMissingExit2(t *testing.T) {
	code := run([]string{"--token-file", "/no/such/token-file-g1", "get", "x"})
	if code != 2 {
		t.Fatalf("exit %d want 2", code)
	}
}

func TestCLICreatePostsJSON(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer lab-token" {
			t.Errorf("auth=%q", r.Header.Get("Authorization"))
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"operation":{"status":"succeeded"},"vm":{"vm_id":"1"}}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	tok := filepath.Join(dir, "t")
	if err := os.WriteFile(tok, []byte("lab-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code := run([]string{
		"--base-url", srv.URL,
		"--token-file", tok,
		"create",
		"--name", "n1",
		"--image-digest", "img",
		"--config-hash", "cfg",
		"--client-token", "ct-9",
	})
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got["client_token"] != "ct-9" || got["name"] != "n1" {
		t.Fatalf("body %#v", got)
	}
}

func TestCLICreateRejectsExtraPositionals(t *testing.T) {
	code := run([]string{
		"--base-url", "http://127.0.0.1:9",
		"create", "--name", "n", "--image-digest", "i", "--config-hash", "c", "EXTRA",
	})
	if code != 2 {
		t.Fatalf("exit %d want 2", code)
	}
}

func TestCLIQuarantineBothArgOrders(t *testing.T) {
	var paths []string
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"operation":{"status":"succeeded"}}`))
	}))
	defer srv.Close()

	code := run([]string{"--base-url", srv.URL, "quarantine", "vm-1", "--expected-version", "3"})
	if code != 0 {
		t.Fatalf("pos-then-flag exit %d", code)
	}
	code = run([]string{"--base-url", srv.URL, "quarantine", "--expected-version", "3", "vm-1"})
	if code != 0 {
		t.Fatalf("flag-then-pos exit %d", code)
	}
	if len(paths) != 2 || paths[0] != "POST /v1/vms/vm-1/quarantine" {
		t.Fatalf("paths %#v", paths)
	}
	for _, b := range bodies {
		if b["expected_version"] != float64(3) {
			t.Fatalf("body %#v", b)
		}
	}
}

func TestCLIRestoreReplaceArgOrders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"operation":{"status":"succeeded"}}`))
	}))
	defer srv.Close()
	cases := [][]string{
		{"--base-url", srv.URL, "restore", "vm-1", "--expected-version", "2"},
		{"--base-url", srv.URL, "restore", "--expected-version", "2", "vm-1"},
		{"--base-url", srv.URL, "replace-generation", "vm-1", "--expected-version", "2", "--image-digest", "i", "--config-hash", "c"},
		{"--base-url", srv.URL, "replace-generation", "--expected-version", "2", "--image-digest", "i", "--config-hash", "c", "vm-1"},
	}
	for _, argv := range cases {
		if code := run(argv); code != 0 {
			t.Fatalf("argv %v exit %d", argv, code)
		}
	}
}

func TestCLIMigrateColdPostsJSON(t *testing.T) {
	var path string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.Method + " " + r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"operation":{"status":"succeeded","stage":"complete"}}`))
	}))
	defer srv.Close()
	code := run([]string{
		"--base-url", srv.URL,
		"migrate-cold", "vm-9",
		"--expected-version", "4",
		"--dest-node", "node-b",
		"--idempotency-key", "idem-cold-1",
		"--source-node", "node-a",
	})
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if path != "POST /v1/vms/vm-9/migrate-cold" {
		t.Fatalf("path %q", path)
	}
	if body["dest_node"] != "node-b" || body["idempotency_key"] != "idem-cold-1" ||
		body["expected_version"] != float64(4) || body["source_node"] != "node-a" {
		t.Fatalf("body %#v", body)
	}
	code = run([]string{"--base-url", srv.URL, "migrate-cold", "vm-9", "--dest-node", "x"})
	if code != 2 {
		t.Fatalf("usage exit %d want 2", code)
	}
}

func TestCLIMalformedHTTP200ExitNonzero(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`<<not-json>>`))
	}))
	defer srv.Close()
	code := run([]string{"--base-url", srv.URL, "get", "x"})
	if code == 0 {
		t.Fatal("protocol failure must be nonzero")
	}
	if code != 1 {
		t.Fatalf("exit %d want 1", code)
	}
}

func TestCLIReplyLossTransportNonzero(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("no hijack")
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close() // drop response → client transport error
	}))
	defer srv.Close()
	code := run([]string{"--base-url", srv.URL, "get", "x"})
	if code == 0 || code == 2 {
		t.Fatalf("transport loss exit %d want 1", code)
	}
}

func TestCLINoLibvirtImportInSource(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, bad := range []string{"libvirt.org", "qemu:///", "sqlite", "store.", "executor."} {
		if strings.Contains(s, bad) {
			t.Fatalf("clavirtctl must not reference %q", bad)
		}
	}
}

func TestCLIStdoutDoesNotLeakToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"vm":{"vm_id":"x"}}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "t")
	secret := "super-secret-token-value"
	if err := os.WriteFile(tokPath, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, _ := os.Pipe()
	rErr, wErr, _ := os.Pipe()
	os.Stdout, os.Stderr = wOut, wErr
	code := run([]string{"--base-url", srv.URL, "--token-file", tokPath, "get", "x"})
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	outBytes, _ := io.ReadAll(rOut)
	errBytes, _ := io.ReadAll(rErr)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	combined := string(outBytes) + string(errBytes)
	if strings.Contains(combined, secret) {
		t.Fatal("token leaked to stdout/stderr")
	}
}

func TestCLIListEnrollStartStop(t *testing.T) {
	var paths []string
	var enrollBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/vms":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"vms":[]}`))
		case r.Method == "POST" && r.URL.Path == "/v1/vms/enroll":
			_ = json.NewDecoder(r.Body).Decode(&enrollBody)
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"operation":{"operation_id":"op1","status":"succeeded"},"vm":{"vm_id":"v1"}}`))
		case r.Method == "POST" && r.URL.Path == "/v1/vms/v1/start":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"operation":{"status":"succeeded"}}`))
		case r.Method == "POST" && r.URL.Path == "/v1/vms/v1/stop":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"operation":{"status":"succeeded"}}`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"x"}}`))
		}
	}))
	defer srv.Close()

	if code := run([]string{"--base-url", srv.URL, "list"}); code != 0 {
		t.Fatalf("list exit %d", code)
	}
	if code := run([]string{"--base-url", srv.URL, "enroll", "--libvirt-uuid", "11111111-1111-1111-1111-111111111111"}); code != 0 {
		t.Fatalf("enroll exit %d", code)
	}
	if enrollBody["libvirt_uuid"] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("enroll body %#v", enrollBody)
	}
	if code := run([]string{"--base-url", srv.URL, "start", "v1", "--expected-version", "3"}); code != 0 {
		t.Fatalf("start exit %d", code)
	}
	if code := run([]string{"--base-url", srv.URL, "stop", "--expected-version", "3", "v1"}); code != 0 {
		t.Fatalf("stop exit %d", code)
	}
	want := []string{
		"GET /v1/vms",
		"POST /v1/vms/enroll",
		"POST /v1/vms/v1/start",
		"POST /v1/vms/v1/stop",
	}
	if len(paths) != len(want) {
		t.Fatalf("paths %#v", paths)
	}
	for i := range want {
		if paths[i] != want[i] {
			t.Fatalf("paths[%d]=%q want %q", i, paths[i], want[i])
		}
	}
}

func TestCLIEnrollStartStopClientToken(t *testing.T) {
	var bodies []map[string]any
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"operation":{"status":"succeeded","operation_id":"op-x"},"vm":{"vm_id":"v1"}}`))
	}))
	defer srv.Close()

	if code := run([]string{
		"--base-url", srv.URL, "enroll",
		"--libvirt-uuid", "11111111-1111-1111-1111-111111111111",
		"--client-token", "ct-enroll",
	}); code != 0 {
		t.Fatalf("enroll exit %d", code)
	}
	if code := run([]string{
		"--base-url", srv.URL, "start", "v1",
		"--expected-version", "2", "--client-token", "ct-start",
	}); code != 0 {
		t.Fatalf("start exit %d", code)
	}
	if code := run([]string{
		"--base-url", srv.URL, "stop", "v1",
		"--expected-version", "3", "--client-token", "ct-stop",
	}); code != 0 {
		t.Fatalf("stop exit %d", code)
	}
	wantPaths := []string{
		"POST /v1/vms/enroll",
		"POST /v1/vms/v1/start",
		"POST /v1/vms/v1/stop",
	}
	if len(paths) != len(wantPaths) {
		t.Fatalf("paths %#v", paths)
	}
	for i := range wantPaths {
		if paths[i] != wantPaths[i] {
			t.Fatalf("paths[%d]=%q want %q", i, paths[i], wantPaths[i])
		}
	}
	if bodies[0]["client_token"] != "ct-enroll" || bodies[0]["libvirt_uuid"] == nil {
		t.Fatalf("enroll body %#v", bodies[0])
	}
	if bodies[1]["client_token"] != "ct-start" || bodies[1]["expected_version"] != float64(2) {
		t.Fatalf("start body %#v", bodies[1])
	}
	if bodies[2]["client_token"] != "ct-stop" || bodies[2]["expected_version"] != float64(3) {
		t.Fatalf("stop body %#v", bodies[2])
	}
}

func TestCLIGCQuarantineRestoreClientTokenPosted(t *testing.T) {
	// CLI→HTTP body contract only (httptest). Executor GC/quarantine token replay is covered elsewhere.
	var bodies []map[string]any
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"operation":{"status":"succeeded","operation_id":"op-x"}}`))
	}))
	defer srv.Close()

	cases := []struct {
		args []string
		path string
		tok  string
		ver  float64
	}{
		{[]string{"quarantine", "v1", "--expected-version", "4", "--client-token", "ct-q"}, "POST /v1/vms/v1/quarantine", "ct-q", 4},
		{[]string{"restore", "v1", "--expected-version", "5", "--client-token", "ct-r"}, "POST /v1/vms/v1/restore", "ct-r", 5},
		{[]string{"gc", "v1", "--expected-version", "6", "--client-token", "ct-gc"}, "POST /v1/vms/v1/gc", "ct-gc", 6},
	}
	for i, tc := range cases {
		args := append([]string{"--base-url", srv.URL}, tc.args...)
		if code := run(args); code != 0 {
			t.Fatalf("%s exit %d", tc.args[0], code)
		}
		if paths[i] != tc.path {
			t.Fatalf("path[%d]=%q want %q", i, paths[i], tc.path)
		}
		if bodies[i]["client_token"] != tc.tok || bodies[i]["expected_version"] != tc.ver {
			t.Fatalf("%s body %#v", tc.args[0], bodies[i])
		}
	}
}

func TestCLIWaitTerminalSucceeded(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/operations/op-wait" {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found"}}`))
			return
		}
		n++
		st := "running"
		if n >= 2 {
			st = "succeeded"
		}
		w.WriteHeader(200)
		_, _ = fmt.Fprintf(w, `{"operation":{"operation_id":"op-wait","status":%q}}`, st)
	}))
	defer srv.Close()
	code := run([]string{"--base-url", srv.URL, "wait", "op-wait", "--timeout-s", "5", "--interval-ms", "50"})
	if code != 0 {
		t.Fatalf("wait exit %d", code)
	}
	if n < 2 {
		t.Fatalf("expected poll, got %d", n)
	}
}

func TestCLIWaitFailedExitsNonzero(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"operation":{"operation_id":"op-f","status":"failed"}}`))
	}))
	defer srv.Close()
	code := run([]string{"--base-url", srv.URL, "wait", "op-f", "--timeout-s", "2", "--interval-ms", "50"})
	if code != 1 {
		t.Fatalf("wait failed exit %d want 1", code)
	}
}

func TestCLIEnrollRequiresUUID(t *testing.T) {
	code := run([]string{"--base-url", "http://127.0.0.1:9", "enroll"})
	if code != 2 {
		t.Fatalf("exit %d want 2", code)
	}
}

func TestCLIWaitParentCancelAbortsGETNoPOST(t *testing.T) {
	// Cancelling the client wait must abort the in-flight GET poll only —
	// never POST a server-side cancel (wait is observation-only).
	var (
		mu      sync.Mutex
		methods []string
		polls   atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Method != http.MethodGet {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":{"code":"internal","message":"wait must not POST"}}`))
			return
		}
		polls.Add(1)
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(80 * time.Millisecond)
		cancel()
	}()
	c := &apiclient.Client{BaseURL: srv.URL}
	_, _, err := cmdWait(ctx, c, []string{"op-cancel", "--timeout-s", "30", "--interval-ms", "50"})
	if err == nil || !strings.Contains(err.Error(), "wait cancelled") {
		t.Fatalf("want wait cancelled, got %v", err)
	}
	if polls.Load() != 1 {
		t.Fatalf("want one aborted GET poll, got %d", polls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	for _, m := range methods {
		if strings.HasPrefix(m, "POST ") {
			t.Fatalf("wait cancel must not POST: %v", methods)
		}
	}
}

func TestCLIWaitHangRespectsTimeoutBudget(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		polls.Add(1)
		<-r.Context().Done() // hang until waitCtx cancel aborts the HTTP call
	}))
	defer srv.Close()

	start := time.Now()
	code := run([]string{
		"--base-url", srv.URL,
		"wait", "op-hang",
		"--timeout-s", "1",
		"--interval-ms", "5000",
	})
	elapsed := time.Since(start)
	if code == 0 || code == 2 {
		t.Fatalf("hang wait exit %d want transport/timeout nonzero", code)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("hang wait overran budget: elapsed=%s", elapsed)
	}
	if elapsed < 400*time.Millisecond {
		t.Fatalf("hang wait returned too fast: elapsed=%s", elapsed)
	}
	if got := polls.Load(); got != 1 {
		t.Fatalf("expected exactly one cancelled poll, got %d (no extra after cancel)", got)
	}
}

func TestCLIWaitIntervalExceedsTimeoutNoExtraPoll(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		polls.Add(1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"operation":{"operation_id":"op-run","status":"running"}}`))
	}))
	defer srv.Close()

	start := time.Now()
	code := run([]string{
		"--base-url", srv.URL,
		"wait", "op-run",
		"--timeout-s", "1",
		"--interval-ms", "5000",
	})
	elapsed := time.Since(start)
	if code == 0 || code == 2 {
		t.Fatalf("interval>timeout exit %d want timeout nonzero", code)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("interval sleep must not exceed wait budget: elapsed=%s", elapsed)
	}
	if got := polls.Load(); got != 1 {
		t.Fatalf("after timeout during interval sleep must not start another poll, got %d", got)
	}
}

func TestCLIWaitTimeoutSBoundsRejectOverflow(t *testing.T) {
	code := run([]string{"--base-url", "http://127.0.0.1:9", "wait", "op", "--timeout-s", "999999999"})
	if code != 2 {
		t.Fatalf("huge timeout-s exit %d want 2", code)
	}
	code = run([]string{"--base-url", "http://127.0.0.1:9", "wait", "op", "--interval-ms", "999999"})
	if code != 2 {
		t.Fatalf("huge interval-ms exit %d want 2", code)
	}
}

func TestCLIResolveBlockedAndMigrateColdPlan(t *testing.T) {
	var paths []string
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.WriteHeader(200)
		if strings.Contains(r.URL.Path, "/plan") {
			_, _ = w.Write([]byte(`{"plan":{"ok":true}}`))
			return
		}
		_, _ = w.Write([]byte(`{"operation":{"status":"resolved"}}`))
	}))
	defer srv.Close()

	code := run([]string{
		"--base-url", srv.URL,
		"resolve-blocked", "vm1",
		"--expected-version", "2",
		"--blocked-operation-id", "op-blocked",
	})
	if code != 0 {
		t.Fatalf("resolve-blocked exit %d", code)
	}
	code = run([]string{
		"--base-url", srv.URL,
		"migrate-cold-plan", "vm1",
		"--expected-version", "2",
		"--dest-node", "node-b",
		"--idempotency-key", "k1",
	})
	if code != 0 {
		t.Fatalf("migrate-cold-plan exit %d", code)
	}
	if paths[0] != "POST /v1/vms/vm1/resolve-blocked" || paths[1] != "POST /v1/vms/vm1/migrate-cold/plan" {
		t.Fatalf("paths %#v", paths)
	}
	if bodies[0]["blocked_operation_id"] != "op-blocked" {
		t.Fatalf("resolve body %#v", bodies[0])
	}
	if bodies[1]["dest_node"] != "node-b" || bodies[1]["idempotency_key"] != "k1" {
		t.Fatalf("plan body %#v", bodies[1])
	}
}

func TestCLIMigrateColdRollbackPostsBoundIntentAndRefusesIncompleteRequest(t *testing.T) {
	var path string
	var body map[string]any
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		path = r.Method + " " + r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"operation":{"status":"succeeded","stage":"migration_rollback_committed"}}`))
	}))
	defer srv.Close()
	code := run([]string{"--base-url", srv.URL, "migrate-cold-rollback", "vm-9", "--expected-version", "7", "--migration-operation-id", "op-forward", "--idempotency-key", "reverse-once"})
	if code != 0 || path != "POST /v1/vms/vm-9/migrate-cold/rollback" || body["expected_version"] != float64(7) || body["migration_operation_id"] != "op-forward" || body["idempotency_key"] != "reverse-once" || len(body) != 3 {
		t.Fatal(code, path, body)
	}
	code = run([]string{"--base-url", srv.URL, "migrate-cold-rollback", "vm-9", "--expected-version", "7", "--idempotency-key", "reverse-once"})
	if code != 2 || calls != 1 {
		t.Fatal("incomplete reverse contacted API", code, calls)
	}
}
