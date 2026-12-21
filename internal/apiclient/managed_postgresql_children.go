package apiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

var ManagedPostgreSQLClusterID = regexp.MustCompile(`^pg-[a-f0-9]{32}$`)
var ManagedPostgreSQLChildName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,62}$`)

type ManagedPostgreSQLChild struct {
	Name         string `json:"name"`
	IntentID     string `json:"intent_id,omitempty"`
	Owner        string `json:"owner,omitempty"`
	AppsGroup    string `json:"apps_group,omitempty"`
	AppsSubnetID string `json:"apps_subnet_id,omitempty"`
}

type ManagedPostgreSQLChildRead struct {
	ClusterID string                 `json:"cluster_id"`
	Version   int                    `json:"cluster_version"`
	VPCID     string                 `json:"vpc_id"`
	User      ManagedPostgreSQLChild `json:"user"`
	Database  ManagedPostgreSQLChild `json:"database"`
}

func ManagedPostgreSQLChildrenPath(cluster, kind string) string {
	return "/v1/project-managed-postgresql/" + cluster + "/" + kind + "s"
}

func CreateManagedPostgreSQLChild(ctx context.Context, client *Client, clusterID, kind string, request map[string]any) (int, any, error) {
	readIntent := func(ctx context.Context) (int, any, string, error) {
		status, body, err := client.Call(ctx, http.MethodPost, "/v1/operations/lookup", map[string]any{
			"op_type": "managed_postgresql_create_child", "cluster_id": clusterID, "request": request,
		})
		if err != nil {
			return status, body, "", fmt.Errorf("original PostgreSQL intent unavailable")
		}
		data, _ := json.Marshal(body)
		var receipt struct {
			Contract  string `json:"intent_lookup_contract"`
			Operation struct {
				ID     string `json:"operation_id"`
				Status string `json:"status"`
			} `json:"operation"`
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &receipt) != nil || receipt.Contract != "v1" ||
			(status == http.StatusOK && receipt.Operation.ID == "") {
			return status, body, "", fmt.Errorf("original PostgreSQL intent unavailable")
		}
		if status == http.StatusNotFound && receipt.Error.Code == "not_found" {
			return status, body, "absent", nil
		}
		if status != http.StatusOK {
			return status, body, "", fmt.Errorf("original PostgreSQL intent lookup returned HTTP %d", status)
		}
		return status, body, receipt.Operation.Status, nil
	}
	status, body, state, err := readIntent(ctx)
	if err != nil || state == "succeeded" {
		return status, body, err
	}
	if state != "absent" && state != "pending" && state != "running" {
		return status, body, fmt.Errorf("original PostgreSQL intent is %q", state)
	}
	writer := *client
	transport := *client.http()
	transport.Timeout = 0
	writer.HTTPClient = &transport
	writeCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	writeStatus, writeBody, writeErr := writer.Call(writeCtx, http.MethodPost, ManagedPostgreSQLChildrenPath(clusterID, kind), request)
	status, body, state, err = readIntent(ctx)
	if err == nil && state == "absent" && writeErr == nil && writeStatus >= 400 && writeStatus < 500 {
		return writeStatus, writeBody, fmt.Errorf("PostgreSQL child create returned HTTP %d", writeStatus)
	}
	if err != nil || state != "succeeded" {
		return status, body, fmt.Errorf("PostgreSQL outcome unconfirmed. Retain the original intent and version")
	}
	return status, body, nil
}
