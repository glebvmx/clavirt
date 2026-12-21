// clavirtctl is the operator CLI for CLAVIRT API and local initialization.
// Env/token/flags remain compatible with installed project credentials.
// Parity target: platform/kvm_platform/cli.py + contracts/fixtures/cli_contract.json
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/apiclient"
	"github.com/glebvmx/clavirt/internal/buildinfo"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(argv []string) int {
	const name = "clavirtctl"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	base := fs.String("base-url", "http://127.0.0.1:8787", "API base URL")
	tokenFile := fs.String("token-file", "", "Bearer token file (or env KVM_PLATFORM_API_TOKEN_FILE); never printed")
	// Global flags may appear only before the subcommand (same as Python argparse).
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	args := fs.Args()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [--base-url URL] [--token-file PATH] <command> ...\n", name)
		fmt.Fprintf(os.Stderr, "commands: version init pki-adopt pki-rollover pki-status pki-renew pki-import pki-backup pki-restore render-alb images managed-postgresql volume create get list enroll import-preview import start stop wait quarantine restore gc replace-generation resolve-blocked unprotect operation reconcile migrate-cold migrate-cold-plan migrate-cold-cleanup migrate-cold-rollback backup-cold backup-cold-resume backup-cold-abort restore-cold restore-cold-resume restore-cold-define restore-cold-complete restore-cold-abort recover-cold recover-cold-prepare recover-cold-stage recover-cold-copy recover-cold-define recover-cold-complete recover-cold-abort\n")
		return 2
	}

	if args[0] == "version" {
		if len(args) != 1 {
			fmt.Fprintf(os.Stderr, "usage: %s version\n", name)
			return 2
		}
		if err := json.NewEncoder(os.Stdout).Encode(buildinfo.Current()); err != nil {
			return 1
		}
		return 0
	}

	if args[0] == "pki-rollover" {
		if err := runProjectRollover(args[1:]); err != nil {
			writeUsageErr(err)
			return 2
		}
		return 0
	}

	if args[0] == "pki-adopt" {
		if err := runProjectAdoption(args[1:]); err != nil {
			writeUsageErr(err)
			return 2
		}
		return 0
	}
	if args[0] == "pki-backup" || args[0] == "pki-restore" {
		if err := runProjectRecovery(args[1:], args[0] == "pki-restore"); err != nil {
			writeUsageErr(err)
			return 2
		}
		return 0
	}

	if args[0] == "pki-status" {
		if err := runProjectStatus(args[1:]); err != nil {
			writeUsageErr(err)
			return 2
		}
		return 0
	}

	if args[0] == "pki-import" {
		if err := runProjectImport(args[1:]); err != nil {
			writeUsageErr(err)
			return 2
		}
		return 0
	}

	if args[0] == "pki-renew" {
		if err := runProjectRenew(args[1:]); err != nil {
			writeUsageErr(err)
			return 2
		}
		return 0
	}

	if args[0] == "init" {
		if err := runProjectInit(args[1:]); err != nil {
			writeUsageErr(err)
			return 2
		}
		return 0
	}

	if args[0] == "render-alb" {
		return runRenderALB(args[1:])
	}

	token, err := apiclient.LoadToken(*tokenFile)
	if err != nil {
		writeUsageErr(err)
		return 2
	}
	client := &apiclient.Client{BaseURL: *base, Token: token}
	cmd := args[0]
	rest := args[1:]

	var (
		status  int
		payload any
	)
	// Client-side cancel (SIGINT) aborts in-flight HTTP/poll only — never implies
	// server operation cancel and never issues a cancel POST.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	switch cmd {
	case "managed-postgresql":
		status, payload, err = cmdManagedPostgreSQL(ctx, client, rest)
	case "volume":
		status, payload, err = cmdVolume(ctx, client, rest)
	case "images":
		if len(rest) != 0 {
			err = usagef("images takes no arguments")
		} else {
			status, payload, err = client.Call(ctx, "GET", "/v1/images", nil)
		}
	case "recover-cold", "recover-cold-prepare", "recover-cold-stage", "recover-cold-copy", "recover-cold-define", "recover-cold-complete", "recover-cold-abort":
		action := strings.TrimPrefix(cmd, "recover-cold")
		action = strings.TrimPrefix(action, "-")
		status, payload, err = cmdColdRestoreOrRecovery(ctx, client, rest, action, "recover-cold")
	case "restore-cold", "restore-cold-resume", "restore-cold-define", "restore-cold-complete", "restore-cold-abort":
		action := ""
		if cmd != "restore-cold" {
			action = strings.TrimPrefix(cmd, "restore-cold-")
		}
		status, payload, err = cmdColdRestore(ctx, client, rest, action)
	case "backup-cold-abort":
		status, payload, err = cmdColdBackupAction(ctx, client, rest, "abort")
	case "backup-cold", "backup-cold-resume":
		status, payload, err = cmdColdBackup(ctx, client, rest, cmd == "backup-cold-resume")
	case "create":
		status, payload, err = cmdCreate(ctx, client, rest)
	case "get":
		status, payload, err = cmdGet(ctx, client, rest)
	case "list":
		status, payload, err = cmdList(ctx, client, rest)
	case "import":
		status, payload, err = cmdImport(ctx, client, rest)
	case "import-preview":
		status, payload, err = cmdImportPreview(ctx, client, rest)
	case "enroll":
		status, payload, err = cmdEnroll(ctx, client, rest)
	case "start":
		status, payload, err = cmdStart(ctx, client, rest)
	case "stop":
		status, payload, err = cmdStop(ctx, client, rest)
	case "wait":
		status, payload, err = cmdWait(ctx, client, rest)
	case "quarantine":
		status, payload, err = cmdQuarantine(ctx, client, rest)
	case "restore":
		status, payload, err = cmdRestore(ctx, client, rest)
	case "gc":
		status, payload, err = cmdGC(ctx, client, rest)
	case "replace-generation":
		status, payload, err = cmdReplaceGeneration(ctx, client, rest)
	case "resolve-blocked":
		status, payload, err = cmdResolveBlocked(ctx, client, rest)
	case "unprotect":
		status, payload, err = cmdUnprotect(ctx, client, rest)
	case "operation":
		status, payload, err = cmdOperation(ctx, client, rest)
	case "reconcile":
		status, payload, err = cmdReconcile(ctx, client, rest)
	case "migrate-cold":
		status, payload, err = cmdMigrateCold(ctx, client, rest)
	case "migrate-cold-plan":
		status, payload, err = cmdMigrateColdPlan(ctx, client, rest)
	case "migrate-cold-rollback":
		status, payload, err = cmdMigrateColdRollback(ctx, client, rest)
	case "migrate-cold-cleanup":
		status, payload, err = cmdMigrateColdCleanup(ctx, client, rest)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		return 2
	}
	if err != nil {
		var pe *apiclient.ProtocolError
		if errors.As(err, &pe) {
			_ = json.NewEncoder(os.Stderr).Encode(map[string]any{
				"error": map[string]any{
					"code":    "protocol",
					"message": apiclient.ScrubForDisplay(pe.Error(), token),
				},
			})
			return 1
		}
		// Usage / validation
		if isUsageErr(err) {
			writeUsageErr(err, token)
			return 2
		}
		// Transport / other
		_ = json.NewEncoder(os.Stderr).Encode(map[string]any{
			"error": map[string]any{"code": "transport", "message": apiclient.ScrubForDisplay(err.Error(), token)},
		})
		return 1
	}
	out, err := apiclient.FormatJSON(payload)
	if err != nil {
		fmt.Fprintln(os.Stderr, apiclient.ScrubForDisplay(err.Error(), token))
		return 1
	}
	fmt.Print(out)
	return apiclient.ExitCodeForHTTP(status)
}

func writeUsageErr(err error, token ...string) {
	tok := ""
	if len(token) > 0 {
		tok = token[0]
	}
	msg := apiclient.ScrubForDisplay(err.Error(), tok)
	_ = json.NewEncoder(os.Stderr).Encode(map[string]any{
		"error": map[string]any{"code": "usage", "message": msg},
	})
}

func usagef(format string, args ...any) error {
	return usageError{msg: fmt.Sprintf(format, args...)}
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func isUsageErr(err error) bool {
	var u usageError
	return errors.As(err, &u)
}

func cmdCreate(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var (
		name, image, cfg, ip, mac, dataVol, clientToken string
		disk, mem, vcpus                                int
		dataDisk                                        int
		dataProtected                                   bool
		sshKeys                                         multiFlag
	)
	disk, mem, vcpus = 10, 2048, 2
	dataDisk = -1
	takes := valueFlags(
		"name", "image-digest", "config-hash", "ip", "mac",
		"disk-gb", "memory-mb", "vcpus", "data-disk-gb",
		"data-volume-path", "client-token", "ssh-authorized-key",
	)
	fs, pos, err := parseCmdFlags("create", args, func(fs *flag.FlagSet) {
		fs.StringVar(&name, "name", "", "")
		fs.StringVar(&image, "image-digest", "", "")
		fs.StringVar(&cfg, "config-hash", "", "")
		fs.StringVar(&ip, "ip", "", "")
		fs.StringVar(&mac, "mac", "", "")
		fs.IntVar(&disk, "disk-gb", 10, "")
		fs.IntVar(&mem, "memory-mb", 2048, "")
		fs.IntVar(&vcpus, "vcpus", 2, "")
		fs.IntVar(&dataDisk, "data-disk-gb", -1, "")
		fs.BoolVar(&dataProtected, "data-protected", false, "")
		fs.StringVar(&dataVol, "data-volume-path", "", "")
		fs.StringVar(&clientToken, "client-token", "", "")
		fs.Var(&sshKeys, "ssh-authorized-key", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	_ = fs
	if len(pos) != 0 {
		return 0, nil, usagef("create: unexpected positional arguments: %v", pos)
	}
	if name == "" || image == "" || cfg == "" {
		return 0, nil, usagef("create requires --name --image-digest --config-hash")
	}
	body := map[string]any{
		"name":           name,
		"image_digest":   image,
		"config_hash":    cfg,
		"disk_gb":        disk,
		"memory_mb":      mem,
		"vcpus":          vcpus,
		"data_protected": dataProtected,
	}
	if ip != "" {
		body["ip"] = ip
	}
	if mac != "" {
		body["mac"] = mac
	}
	if dataVol != "" {
		body["data_volume_path"] = dataVol
	}
	if dataDisk >= 0 {
		body["data_disk_gb"] = dataDisk
	}
	if len(sshKeys) > 0 {
		body["ssh_authorized_keys"] = []string(sshKeys)
	}
	if clientToken != "" {
		body["client_token"] = clientToken
	}
	return c.Call(ctx, "POST", "/v1/vms", body)
}

func cmdGet(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	if len(args) != 1 || stringsHasFlag(args[0]) {
		return 0, nil, usagef("get requires vm_id")
	}
	return c.Call(ctx, "GET", "/v1/vms/"+args[0], nil)
}

func cmdList(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	if len(args) != 0 {
		return 0, nil, usagef("list takes no arguments")
	}
	return c.Call(ctx, "GET", "/v1/vms", nil)
}

func cmdEnroll(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var uuid, clientToken string
	takes := valueFlags("libvirt-uuid", "client-token")
	fs, pos, err := parseCmdFlags("enroll", args, func(fs *flag.FlagSet) {
		fs.StringVar(&uuid, "libvirt-uuid", "", "")
		fs.StringVar(&clientToken, "client-token", "", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 0 {
		return 0, nil, usagef("enroll takes no positionals (use --libvirt-uuid)")
	}
	if !flagPassed(fs, "libvirt-uuid") || uuid == "" {
		return 0, nil, usagef("enroll requires --libvirt-uuid")
	}
	body := map[string]any{"libvirt_uuid": uuid}
	if clientToken != "" {
		body["client_token"] = clientToken
	}
	return c.Call(ctx, "POST", "/v1/vms/enroll", body)
}

func cmdStart(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	return cmdPower(ctx, c, "start", args)
}

func cmdStop(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	return cmdPower(ctx, c, "stop", args)
}

func cmdPower(ctx context.Context, c *apiclient.Client, action string, args []string) (int, any, error) {
	var exp int
	var clientToken string
	takes := valueFlags("expected-version", "client-token")
	fs, pos, err := parseCmdFlags(action, args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&clientToken, "client-token", "", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 {
		return 0, nil, usagef("%s requires vm_id", action)
	}
	if !flagPassed(fs, "expected-version") {
		return 0, nil, usagef("%s requires --expected-version", action)
	}
	body := map[string]any{"expected_version": exp}
	if clientToken != "" {
		body["client_token"] = clientToken
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+"/"+action, body)
}

const (
	waitMaxTimeoutS   = 86400 // 24h; keeps time.Duration(timeoutS)*time.Second in range
	waitMaxIntervalMs = 60000
)

// cmdWait polls GET /v1/operations/{id} until terminal status or timeout (HTTP-only).
// --timeout-s bounds the whole wait: every HTTP Call and the inter-poll sleep use a
// child context.WithTimeout so a hung transport or interval > remaining budget cannot
// overrun the wall clock. Parent ctx cancel / SIGINT ends the client wait only
// (aborts GET/poll); it does not cancel the server-side operation and never POSTs.
func cmdWait(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var timeoutS, intervalMs int
	takes := valueFlags("timeout-s", "interval-ms")
	fs, pos, err := parseCmdFlags("wait", args, func(fs *flag.FlagSet) {
		fs.IntVar(&timeoutS, "timeout-s", 120, "")
		fs.IntVar(&intervalMs, "interval-ms", 500, "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	_ = fs
	if len(pos) != 1 {
		return 0, nil, usagef("wait requires operation_id")
	}
	if timeoutS < 1 || timeoutS > waitMaxTimeoutS {
		return 0, nil, usagef("wait --timeout-s must be 1..%d", waitMaxTimeoutS)
	}
	if intervalMs < 50 || intervalMs > waitMaxIntervalMs {
		return 0, nil, usagef("wait --interval-ms must be 50..%d", waitMaxIntervalMs)
	}

	waitCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutS)*time.Second)
	defer cancel()

	var lastStatus int
	var lastPayload any
	for {
		lastStatus, lastPayload, err = c.Call(waitCtx, "GET", "/v1/operations/"+pos[0], nil)
		if err != nil {
			if waitCtx.Err() != nil {
				return 0, nil, waitAbortErr(timeoutS, lastPayload, waitCtx.Err())
			}
			return 0, nil, err
		}
		if lastStatus >= 200 && lastStatus < 300 {
			st, ok := operationStatus(lastPayload)
			if ok && isTerminalOpStatus(st) {
				if st == "succeeded" || st == "resolved" {
					return lastStatus, lastPayload, nil
				}
				// failed/blocked: surface as non-2xx exit via ExitCodeForHTTP
				return 409, lastPayload, nil
			}
		} else {
			return lastStatus, lastPayload, nil
		}
		if err := waitCtx.Err(); err != nil {
			return 0, nil, waitAbortErr(timeoutS, lastPayload, err)
		}
		timer := time.NewTimer(time.Duration(intervalMs) * time.Millisecond)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return 0, nil, waitAbortErr(timeoutS, lastPayload, waitCtx.Err())
		case <-timer.C:
		}
	}
}

func waitAbortErr(timeoutS int, lastPayload any, cause error) error {
	st := operationStatusOrEmpty(lastPayload)
	if errors.Is(cause, context.DeadlineExceeded) {
		return fmt.Errorf("wait timeout after %ds (last status=%q): %w", timeoutS, st, cause)
	}
	return fmt.Errorf("wait cancelled (last status=%q): %w", st, cause)
}

func operationStatus(payload any) (string, bool) {
	root, ok := payload.(map[string]any)
	if !ok {
		return "", false
	}
	op, ok := root["operation"].(map[string]any)
	if !ok {
		return "", false
	}
	st, ok := op["status"].(string)
	return st, ok && st != ""
}

func operationStatusOrEmpty(payload any) string {
	st, _ := operationStatus(payload)
	return st
}

func isTerminalOpStatus(st string) bool {
	switch st {
	case "succeeded", "failed", "blocked", "resolved":
		return true
	default:
		return false
	}
}

func cmdQuarantine(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var exp int
	var tok string
	takes := valueFlags("expected-version", "client-token")
	fs, pos, err := parseCmdFlags("quarantine", args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&tok, "client-token", "", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 {
		return 0, nil, usagef("quarantine requires vm_id")
	}
	if !flagPassed(fs, "expected-version") {
		return 0, nil, usagef("quarantine requires --expected-version")
	}
	body := map[string]any{"expected_version": exp}
	if tok != "" {
		body["client_token"] = tok
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+"/quarantine", body)
}

func cmdRestore(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var exp int
	var tok string
	takes := valueFlags("expected-version", "client-token")
	fs, pos, err := parseCmdFlags("restore", args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&tok, "client-token", "", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 {
		return 0, nil, usagef("restore requires vm_id")
	}
	if !flagPassed(fs, "expected-version") {
		return 0, nil, usagef("restore requires --expected-version")
	}
	body := map[string]any{"expected_version": exp}
	if tok != "" {
		body["client_token"] = tok
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+"/restore", body)
}

func cmdReplaceGeneration(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var exp int
	var image, cfg, tok string
	var keys multiFlag
	takes := valueFlags("expected-version", "image-digest", "config-hash", "client-token", "ssh-authorized-key")
	fs, pos, err := parseCmdFlags("replace-generation", args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&image, "image-digest", "", "")
		fs.StringVar(&cfg, "config-hash", "", "")
		fs.StringVar(&tok, "client-token", "", "")
		fs.Var(&keys, "ssh-authorized-key", "Explicit Ed25519 key for the new generation (repeatable)")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 {
		return 0, nil, usagef("replace-generation requires vm_id")
	}
	if !flagPassed(fs, "expected-version") || image == "" || cfg == "" {
		return 0, nil, usagef("replace-generation requires --expected-version --image-digest --config-hash")
	}
	body := map[string]any{
		"expected_version": exp,
		"image_digest":     image,
		"config_hash":      cfg,
	}
	if tok != "" {
		body["client_token"] = tok
	}
	if len(keys) > 0 {
		body["ssh_authorized_keys"] = []string(keys)
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+"/replace-generation", body)
}

func cmdGC(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var exp int
	var tok string
	takes := valueFlags("expected-version", "client-token")
	fs, pos, err := parseCmdFlags("gc", args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&tok, "client-token", "", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 {
		return 0, nil, usagef("gc requires vm_id")
	}
	if !flagPassed(fs, "expected-version") {
		return 0, nil, usagef("gc requires --expected-version")
	}
	body := map[string]any{"expected_version": exp}
	if tok != "" {
		body["client_token"] = tok
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+"/gc", body)
}

func cmdResolveBlocked(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var exp int
	var blockedOp string
	takes := valueFlags("expected-version", "blocked-operation-id")
	fs, pos, err := parseCmdFlags("resolve-blocked", args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&blockedOp, "blocked-operation-id", "", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 {
		return 0, nil, usagef("resolve-blocked requires vm_id")
	}
	if !flagPassed(fs, "expected-version") || blockedOp == "" {
		return 0, nil, usagef("resolve-blocked requires --expected-version --blocked-operation-id")
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+"/resolve-blocked", map[string]any{
		"expected_version":     exp,
		"blocked_operation_id": blockedOp,
	})
}

func cmdUnprotect(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	if len(args) != 1 || stringsHasFlag(args[0]) {
		return 0, nil, usagef("unprotect requires vm_id")
	}
	return c.Call(ctx, "POST", "/v1/vms/"+args[0]+"/unprotect", map[string]any{})
}

func cmdOperation(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	if len(args) != 1 || stringsHasFlag(args[0]) {
		return 0, nil, usagef("operation requires operation_id")
	}
	return c.Call(ctx, "GET", "/v1/operations/"+args[0], nil)
}

func cmdReconcile(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	if len(args) != 0 {
		return 0, nil, usagef("reconcile takes no arguments")
	}
	return c.Call(ctx, "POST", "/v1/reconcile", map[string]any{})
}

func cmdMigrateCold(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	return cmdMigrateColdCommon(ctx, c, "migrate-cold", "/migrate-cold", args)
}

func cmdMigrateColdPlan(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	return cmdMigrateColdCommon(ctx, c, "migrate-cold-plan", "/migrate-cold/plan", args)
}

func cmdMigrateColdCommon(ctx context.Context, c *apiclient.Client, name, pathSuffix string, args []string) (int, any, error) {
	var exp int
	var dest, key, src string
	takes := valueFlags("expected-version", "dest-node", "idempotency-key", "source-node")
	fs, pos, err := parseCmdFlags(name, args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&dest, "dest-node", "", "")
		fs.StringVar(&key, "idempotency-key", "", "")
		fs.StringVar(&src, "source-node", "", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	_ = fs
	if len(pos) != 1 {
		return 0, nil, usagef("%s requires vm_id", name)
	}
	if !flagPassed(fs, "expected-version") || dest == "" || key == "" {
		return 0, nil, usagef("%s requires --expected-version --dest-node --idempotency-key", name)
	}
	body := map[string]any{
		"expected_version": exp,
		"dest_node":        dest,
		"idempotency_key":  key,
	}
	if src != "" {
		body["source_node"] = src
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+pathSuffix, body)
}

func cmdMigrateColdCleanup(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var exp int
	var key string
	takes := valueFlags("expected-version", "idempotency-key")
	fs, pos, err := parseCmdFlags("migrate-cold-cleanup", args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&key, "idempotency-key", "", "")
	}, takes)
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	_ = fs
	if len(pos) != 1 {
		return 0, nil, usagef("migrate-cold-cleanup requires vm_id")
	}
	if !flagPassed(fs, "expected-version") || key == "" {
		return 0, nil, usagef("migrate-cold-cleanup requires --expected-version --idempotency-key")
	}
	body := map[string]any{
		"expected_version": exp,
		"idempotency_key":  key,
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+"/migrate-cold/cleanup-source", body)
}

type multiFlag []string

func (m *multiFlag) String() string { return strconv.Itoa(len(*m)) }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func flagPassed(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func stringsHasFlag(s string) bool {
	return len(s) > 1 && s[0] == '-'
}

func cmdImportPreview(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var uuid string
	_, pos, err := parseCmdFlags("import-preview", args, func(fs *flag.FlagSet) {
		fs.StringVar(&uuid, "libvirt-uuid", "", "physical UUID of existing VM")
	}, valueFlags("libvirt-uuid"))
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 0 || uuid == "" {
		return 0, nil, usagef("import-preview requires --libvirt-uuid and no positionals")
	}
	return c.Call(ctx, "POST", "/v1/vms/import-preview", map[string]any{"libvirt_uuid": uuid})
}

func cmdImport(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var uuid, node, fingerprint, token string
	var version int
	fs, pos, err := parseCmdFlags("import", args, func(fs *flag.FlagSet) {
		fs.StringVar(&uuid, "libvirt-uuid", "", "")
		fs.StringVar(&node, "node-id", "", "")
		fs.StringVar(&fingerprint, "preview-fingerprint", "", "")
		fs.StringVar(&token, "client-token", "", "")
		fs.IntVar(&version, "expected-version", 0, "")
	}, valueFlags("libvirt-uuid", "node-id", "preview-fingerprint", "client-token", "expected-version"))
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 0 || uuid == "" || node == "" || fingerprint == "" || token == "" || !flagPassed(fs, "expected-version") || version < 0 {
		return 0, nil, usagef("import requires --libvirt-uuid --node-id --preview-fingerprint --client-token --expected-version")
	}
	return c.Call(ctx, "POST", "/v1/vms/import", map[string]any{"libvirt_uuid": uuid, "node_id": node, "preview_fingerprint": fingerprint, "client_token": token, "expected_version": version})
}

func cmdMigrateColdRollback(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var exp int
	var key, migrationID string
	fs, pos, err := parseCmdFlags("migrate-cold-rollback", args, func(fs *flag.FlagSet) {
		fs.IntVar(&exp, "expected-version", 0, "")
		fs.StringVar(&key, "idempotency-key", "", "")
		fs.StringVar(&migrationID, "migration-operation-id", "", "")
	}, valueFlags("expected-version", "idempotency-key", "migration-operation-id"))
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 || !flagPassed(fs, "expected-version") || key == "" || migrationID == "" {
		return 0, nil, usagef("migrate-cold-rollback requires vm_id --expected-version --idempotency-key --migration-operation-id")
	}
	return c.Call(ctx, "POST", "/v1/vms/"+pos[0]+"/migrate-cold/rollback", map[string]any{"expected_version": exp, "idempotency_key": key, "migration_operation_id": migrationID})
}
