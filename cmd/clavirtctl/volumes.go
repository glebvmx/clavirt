package main

import (
	"context"
	"flag"
	"net/url"

	"github.com/glebvmx/clavirt/internal/apiclient"
)

func cmdVolume(ctx context.Context, c *apiclient.Client, args []string) (int, any, error) {
	var action, token, reconcile string
	var version, size int
	fs, pos, err := parseCmdFlags("volume", args, func(fs *flag.FlagSet) {
		fs.StringVar(&action, "action", "", "attach|detach|snapshot|restore|resize (clone-and-grow)")
		fs.StringVar(&token, "client-token", "", "durable intent key")
		fs.StringVar(&reconcile, "reconcile", "", "explicit observed complete|abort; never repeats effects")
		fs.IntVar(&version, "expected-version", 0, "")
		fs.IntVar(&size, "size-gb", 0, "")
	}, valueFlags("action", "client-token", "reconcile", "expected-version", "size-gb"))
	if err != nil {
		return 0, nil, usageError{msg: err.Error()}
	}
	if len(pos) != 2 || action == "" || token == "" || !flagPassed(fs, "expected-version") {
		return 0, nil, usagef("volume requires VM_ID VOLUME_ID --action --expected-version --client-token")
	}
	body := map[string]any{"expected_version": version, "client_token": token}
	if flagPassed(fs, "size-gb") {
		body["size_gb"] = size
	}
	if reconcile != "" {
		body["reconcile"] = reconcile
	}
	return c.Call(ctx, "POST", "/v1/vms/"+url.PathEscape(pos[0])+"/volumes/"+url.PathEscape(pos[1])+"/"+url.PathEscape(action), body)
}
