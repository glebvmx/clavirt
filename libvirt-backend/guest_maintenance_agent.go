package libvirtbackend

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// The only QGA program is the embedded payload; callers supply no executable/argv.
func runGuestMaintenanceAgent(ctx context.Context, payload []byte, guard func() error, rpc func(string, any) (json.RawMessage, error)) ([]byte, error) {
	return runFixedGuestAgent(ctx, payload, guestMaintenanceScript, guard, rpc)
}

// Internal only: the two wrappers select compile-time embedded programs. Neither
// HTTP nor a private profile can select an executable, script or command.
func runGuestNetworkAgent(ctx context.Context, payload []byte, guard func() error, rpc func(string, any) (json.RawMessage, error)) ([]byte, error) {
	return runFixedGuestAgent(ctx, payload, guestNetworkScript, guard, rpc)
}
func runFixedGuestAgent(ctx context.Context, payload []byte, script string, guard func() error, rpc func(string, any) (json.RawMessage, error)) ([]byte, error) {
	return runFixedGuestAgentWithBudget(ctx, 40*time.Second, payload, script, guard, rpc)
}

func runFixedGuestAgentWithBudget(ctx context.Context, budget time.Duration, payload []byte, script string, guard func() error, rpc func(string, any) (json.RawMessage, error)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	call := func(command string, args any) (json.RawMessage, error) {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		if e := guard(); e != nil {
			return nil, e
		}
		return rpc(command, args)
	}
	raw, e := call("guest-exec", map[string]any{"path": "/usr/bin/python3", "arg": []string{"-I", "-c", script}, "input-data": base64.StdEncoding.EncodeToString(payload), "capture-output": true})
	if e != nil {
		return nil, e
	}
	var launch struct {
		PID int64 `json:"pid"`
	}
	if json.Unmarshal(raw, &launch) != nil || launch.PID < 1 {
		return nil, fmt.Errorf("guest PID unknown")
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		raw, e = call("guest-exec-status", map[string]any{"pid": launch.PID})
		if e != nil {
			return nil, e
		}
		var status struct {
			Exited       bool   `json:"exited"`
			ExitCode     *int   `json:"exitcode"`
			Signal       *int   `json:"signal"`
			Out          string `json:"out-data"`
			Truncated    bool   `json:"out-truncated"`
			ErrTruncated bool   `json:"err-truncated"`
		}
		if json.Unmarshal(raw, &status) != nil {
			return nil, fmt.Errorf("guest status malformed")
		}
		if !status.Exited {
			continue
		}
		if status.ExitCode == nil || *status.ExitCode != 0 || status.Signal != nil || status.Truncated || status.ErrTruncated {
			return nil, fmt.Errorf("guest maintenance refused or incomplete")
		}
		data, e := base64.StdEncoding.DecodeString(status.Out)
		if e != nil || len(data) > 8<<10 {
			return nil, fmt.Errorf("guest proof exceeds bound")
		}
		return data, nil
	}
}
