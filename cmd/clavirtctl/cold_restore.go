package main

import (
	"context"
	"flag"
	"github.com/glebvmx/clavirt/internal/apiclient"
	"net/http"
	"net/url"
	"time"
)

func cmdColdRestore(ctx context.Context, c *apiclient.Client, args []string, action string) (int, any, error) {
	return cmdColdRestoreOrRecovery(ctx, c, args, action, "restore-cold")
}
func cmdColdRestoreOrRecovery(ctx context.Context, c *apiclient.Client, args []string, action, command string) (int, any, error) {
	name, suffix := command, "/"+command
	if action != "" {
		name += "-" + action
		suffix += "/" + action
	}
	var version, timeout int
	var key, backup string
	fs, pos, err := parseCmdFlags(name, args, func(fs *flag.FlagSet) {
		fs.IntVar(&version, "expected-version", 0, "")
		fs.StringVar(&key, "idempotency-key", "", "")
		fs.StringVar(&backup, "backup-operation-id", "", "")
		fs.IntVar(&timeout, "timeout-s", 1800, "")
	}, valueFlags("expected-version", "idempotency-key", "backup-operation-id", "timeout-s"))
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 1 || !flagPassed(fs, "expected-version") || version < 1 || uint64(version) > 9007199254740991 || key == "" || backup == "" || timeout < 1 || timeout > waitMaxTimeoutS {
		return 0, nil, usagef("%s requires vm_id --expected-version >0 --backup-operation-id --idempotency-key and --timeout-s 1..%d", name, waitMaxTimeoutS)
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	client := *c
	transport := http.Client{}
	if c.HTTPClient != nil {
		transport = *c.HTTPClient
	}
	transport.Timeout = 0
	client.HTTPClient = &transport
	return client.Call(callCtx, "POST", "/v1/vms/"+url.PathEscape(pos[0])+suffix, map[string]any{"expected_version": version, "backup_operation_id": backup, "idempotency_key": key})
}
