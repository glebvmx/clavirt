package main

import (
	"context"
	"flag"
	"github.com/glebvmx/clavirt/internal/apiclient"
	"net/http"
	"net/url"
	"time"
)

func cmdColdBackup(ctx context.Context, c *apiclient.Client, args []string, resume bool) (int, any, error) {
	action := ""
	if resume {
		action = "resume"
	}
	return cmdColdBackupAction(ctx, c, args, action)
}
func cmdColdBackupAction(ctx context.Context, c *apiclient.Client, args []string, action string) (int, any, error) {
	name, suffix := "backup-cold", "/backup-cold"
	if action != "" {
		name += "-" + action
		suffix += "/" + action
	}
	var version, timeout int
	var key string
	fs, pos, err := parseCmdFlags(name, args, func(fs *flag.FlagSet) {
		fs.IntVar(&version, "expected-version", 0, "")
		fs.StringVar(&key, "idempotency-key", "", "")
		fs.IntVar(&timeout, "timeout-s", 1800, "")
	}, valueFlags("expected-version", "idempotency-key", "timeout-s"))
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 || !flagPassed(fs, "expected-version") || version < 1 || key == "" || timeout < 1 || timeout > waitMaxTimeoutS {
		return 0, nil, usagef("%s requires vm_id --expected-version >0 --idempotency-key and --timeout-s 1..%d", name, waitMaxTimeoutS)
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	// Only this long-running command overrides the generic 60s client timeout.
	// Preserve configured transport/auth; the request context bounds the call.
	client := *c
	transport := http.Client{}
	if c.HTTPClient != nil {
		transport = *c.HTTPClient
	}
	transport.Timeout = 0
	client.HTTPClient = &transport
	return client.Call(callCtx, "POST", "/v1/vms/"+url.PathEscape(pos[0])+suffix, map[string]any{"expected_version": version, "idempotency_key": key})
}
