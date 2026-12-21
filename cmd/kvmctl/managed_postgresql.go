package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/apiclient"
	"github.com/glebvmx/clavirt/internal/fssecure"
)

func cmdManagedPostgreSQL(ctx context.Context, input *apiclient.Client, args []string) (int, any, error) {
	if len(args) < 2 || (args[0] != "user" && args[0] != "database") {
		return 0, nil, usagef("managed-postgresql requires user or database followed by list, get or create")
	}
	kind, action := args[0], args[1]
	if action != "list" && action != "get" && action != "create" {
		return 0, nil, usagef("managed-postgresql requires list, get or create")
	}
	fs := flag.NewFlagSet("managed-postgresql "+kind+" "+action, flag.ContinueOnError)
	clusterID := fs.String("cluster-id", "", "Managed PostgreSQL cluster ID")
	caFile := fs.String("ca-file", "", "Pinned API CA file")
	var intent, owner, group, subnet string
	var version int
	if action == "create" {
		fs.StringVar(&intent, "intent-id", "", "Stable operation intent")
		fs.IntVar(&version, "expected-version", 0, "Cluster version from list")
		if kind == "database" {
			fs.StringVar(&owner, "owner", "", "Managed PostgreSQL username")
			fs.StringVar(&group, "apps-group", "", "Existing application security group")
			fs.StringVar(&subnet, "apps-subnet-id", "", "Existing application subnet")
		}
	}
	rest := args[2:]
	var name string
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		name, rest = rest[0], rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return 0, nil, usagef("%s", err)
	}
	if name == "" && fs.NArg() == 1 {
		name = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return 0, nil, usagef("expected a single PostgreSQL child name")
	}
	if !apiclient.ManagedPostgreSQLClusterID.MatchString(*clusterID) ||
		(action == "list" && name != "") ||
		(action != "list" && !apiclient.ManagedPostgreSQLChildName.MatchString(name)) {
		return 0, nil, usagef("expected a cluster ID and, for get and create, a valid name")
	}
	endpoint, err := url.Parse(input.BaseURL)
	if err != nil || endpoint.User != nil || endpoint.Host == "" || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return 0, nil, usagef("invalid project API endpoint")
	}
	ip := net.ParseIP(endpoint.Hostname())
	if endpoint.Scheme != "https" && !(endpoint.Scheme == "http" &&
		(endpoint.Hostname() == "localhost" || (ip != nil && ip.IsLoopback()))) {
		return 0, nil, usagef("managed PostgreSQL requires HTTPS or loopback HTTP")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if *caFile != "" {
		raw, err := fssecure.ReadOwnerOnlyFile(*caFile)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(raw) {
			return 0, nil, usagef("API CA file unavailable or invalid")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	}
	client := *input
	client.HTTPClient = &http.Client{Transport: transport, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client.MaxResponseBytes = 4 << 20
	collection := apiclient.ManagedPostgreSQLChildrenPath(*clusterID, kind)
	if action == "get" {
		return client.Call(ctx, http.MethodGet, collection+"/"+name, nil)
	}
	status, body, err := client.Call(ctx, http.MethodGet, collection, nil)
	if action == "list" || err != nil || status != http.StatusOK {
		return status, body, err
	}
	if intent == "" || version < 1 || (kind == "database" && (owner == "" || group == "" || subnet == "")) {
		return 0, nil, usagef("create requires the original intent, cluster version and database admission settings")
	}
	var current apiclient.ManagedPostgreSQLChildRead
	data, _ := json.Marshal(body)
	if json.Unmarshal(data, &current) != nil || current.ClusterID != *clusterID || current.VPCID == "" {
		return 0, nil, usagef("managed PostgreSQL authority unavailable")
	}
	request := map[string]any{"vpc_id": current.VPCID, "expected_version": version,
		"client_token": kind + ":" + name + ":" + intent,
		kind:           apiclient.ManagedPostgreSQLChild{Name: name, IntentID: intent, Owner: owner, AppsGroup: group, AppsSubnetID: subnet},
	}
	return apiclient.CreateManagedPostgreSQLChild(ctx, &client, *clusterID, kind, request)
}
