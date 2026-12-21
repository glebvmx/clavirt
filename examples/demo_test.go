// Package examples exercises the CLI, project API and portal on a fake host.
package examples

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebvmx/clavirt/internal/store"
)

func TestDemo(t *testing.T) {
	work := os.Getenv("CLAVIRT_DEMO_DIR")
	if work == "" {
		t.Skip("make demo supplies the two local executables")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	absolute, err := filepath.Abs(work)
	check(err)
	work, err = filepath.EvalSymlinks(absolute)
	check(err)
	root := filepath.Join(work, "demo")
	private := filepath.Join(root, "private")
	check(os.Mkdir(root, 0700))
	defer os.RemoveAll(root)
	check(os.Mkdir(private, 0700))
	write := func(name, data string) string {
		path := filepath.Join(private, name)
		check(os.WriteFile(path, []byte(data), 0600))
		return path
	}
	save := func(name string, data any) string {
		b, err := json.Marshal(data)
		check(err)
		return write(name, string(b))
	}
	key := func() string {
		b := make([]byte, 32)
		_, err := rand.Read(b)
		check(err)
		return hex.EncodeToString(b)
	}
	cli := func(args ...string) []byte {
		cmd := exec.Command(filepath.Join(work, "clavirtctl"), args...)
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		check(err)
		return out
	}
	for range 2 {
		cli("init", "--project", "demo", "--project-root", root)
	}
	ca := filepath.Join(private, "pki", "ca", "root.pem")
	pem, err := os.ReadFile(ca)
	check(err)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("missing local CA")
	}
	t.Setenv("SSL_CERT_FILE", ca)
	p := store.ProjectPolicy{ID: "demo", StorageRoot: root, Network: "demo-private",
		HostUUID: "lab-fake", NetworkUUID: "11111111-2222-4333-8444-555555555555",
		NetworkXMLSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("demo"))),
		CIDR: "10.50.1.0/24", Gateway: "10.50.1.1", MaxVMs: 1, MaxCPU: 2, MaxMemory: 1024, MaxDisk: 20}
	token := "clavirt:demo:" + p.Authority() + ":reader:" + key()
	file := write("reader.token", token)
	profile := save("project.json", map[string]any{
		"policy": p, "image_digests": []string{strings.Repeat("a", 64)},
		"principals": []map[string]string{{"role": "viewer", "actor": "reader", "token_file": file}},
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	addr := listener.Addr().String()
	check(listener.Close())
	base := "https://" + addr
	login := key()
	ui := save("ui.json", map[string]any{"project_only": true, "public_url": base,
		"local_token_file": write("portal.token", login),
		"project": map[string]string{"endpoint": base, "ca_file": ca, "token_file": file,
			"project_id": p.ID, "actor": "reader", "authority_sha256": p.Authority()},
	})
	db := p.JournalPath()
	cmd := exec.Command(filepath.Join(work, "clavirtd"), "--lab-fake-host", "--deny-host-mutate",
		"--auth", "on", "--project-profile", profile, "--storage-root", root, "--db", db,
		"--owner-lock", db+".owner.lock", "--node-id", "demo", "--bind", addr)
	cmd.Env = []string{"CLAVIRT_UI_CONFIG=" + ui, "PATH=/usr/bin:/bin", "GODEBUG=tlsmlkem=1"}
	cmd.Stderr = os.Stderr
	check(cmd.Start())
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	jar, err := cookiejar.New(nil)
	check(err)
	client := &http.Client{Jar: jar, Timeout: 4 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for deadline := time.Now().Add(15 * time.Second); ; {
		resp, err := client.Get(base + "/ui/login")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("login page returned %d", resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	call := func(method, path, body string, want int) string {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		check(err)
		if strings.HasPrefix(path, "/v1/") {
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
		} else if method == "POST" {
			req.Header.Set("Origin", base)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		check(err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		check(err)
		if resp.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, resp.StatusCode, want)
		}
		return string(data)
	}
	var meta struct{ Role string }
	check(json.Unmarshal([]byte(call("GET", "/v1/project", "", 200)), &meta))
	if meta.Role != "viewer" {
		t.Fatal("unexpected role")
	}
	call("POST", "/v1/vms", "{}", 403)
	var list struct{ VMs []any }
	check(json.Unmarshal(cli("--base-url", base, "--token-file", file, "list"), &list))
	if list.VMs == nil || len(list.VMs) != 0 {
		t.Fatal("expected an empty VM list")
	}
	call("POST", "/ui/auth/local", "token="+url.QueryEscape(login), 303)
	if !strings.Contains(call("GET", "/ui/project", "", 200), "CLAVIRT") {
		t.Fatal("project portal missing")
	}
	var portal struct{ VMs []any }
	check(json.Unmarshal([]byte(call("GET", "/ui/api/project/vms", "", 200)), &portal))
	if portal.VMs == nil || len(portal.VMs) != 0 {
		t.Fatal("portal inventory differs from CLI")
	}
	t.Log("demo on loopback TLS | viewer | create denied (403) | 0 VMs | portal OK")
}
