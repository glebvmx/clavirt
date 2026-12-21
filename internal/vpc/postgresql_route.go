package vpc

import (
	"bytes"
	"fmt"
	"net/netip"
	"sort"
)

// PostgreSQLRoute is the private write address and its app leases. The address
// is reserved in the VPC outside its subnets and never assigned to a host NIC.
type PostgreSQLRoute struct {
	VPCID               string
	WriteIP             netip.Addr
	Primary             netip.Addr
	Clients             []netip.Addr
	MultipleAppsSubnets bool
}

type resolvedPostgreSQLRoute struct {
	PostgreSQLRoute
	from []string
	to   string
}

func resolvePostgreSQLRoutes(routes []PostgreSQLRoute, subnets []RoutedSubnet, ingress []resolvedIngress) ([]resolvedPostgreSQLRoute, error) {
	if len(routes) > 64 {
		return nil, fmt.Errorf("too many PostgreSQL publications on the node")
	}
	used := make(map[netip.Addr]bool, len(routes)+len(ingress))
	for _, rule := range ingress {
		used[rule.Frontend] = true
	}
	var resolved []resolvedPostgreSQLRoute
	for _, route := range routes {
		database := findRoutedSubnet(route.Primary, subnets)
		if !route.WriteIP.Is4() || !route.WriteIP.IsPrivate() || database == nil ||
			database.VPCID != route.VPCID || used[route.WriteIP] || len(route.Clients) > 64 {
			return nil, fmt.Errorf("invalid or duplicate PostgreSQL route")
		}
		for _, subnet := range subnets {
			if subnet.Prefix.Contains(route.WriteIP) {
				return nil, fmt.Errorf("PostgreSQL write address overlaps a subnet")
			}
		}
		used[route.WriteIP] = true
		record := resolvedPostgreSQLRoute{PostgreSQLRoute: route, to: database.Bridge}
		record.Clients = append([]netip.Addr(nil), route.Clients...)
		sort.Slice(record.Clients, func(i, j int) bool { return record.Clients[i].Less(record.Clients[j]) })
		for i, client := range record.Clients {
			apps := findRoutedSubnet(client, subnets)
			if apps == nil || apps.VPCID != route.VPCID || apps.Bridge == record.to ||
				i > 0 && (record.Clients[i-1] == client || !route.MultipleAppsSubnets && record.from[0] != apps.Bridge) {
				return nil, fmt.Errorf("PostgreSQL clients must be unique leases from allowed app subnets")
			}
			record.from = append(record.from, apps.Bridge)
		}
		resolved = append(resolved, record)
	}
	sort.Slice(resolved, func(i, j int) bool { return resolved[i].WriteIP.Less(resolved[j].WriteIP) })
	return resolved, nil
}

func renderPostgreSQLForward(output *bytes.Buffer, routes []resolvedPostgreSQLRoute) {
	for _, route := range routes {
		for i, client := range route.Clients {
			fmt.Fprintf(output, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp dport 5432 ct original ip daddr %s ct state 0x2,0x8 accept\n",
				route.from[i], route.to, client, route.Primary, route.WriteIP)
			fmt.Fprintf(output, "  iifname %q oifname %q ip saddr %s ip daddr %s tcp sport 5432 ct original ip daddr %s ct state 0x2 accept\n",
				route.to, route.from[i], route.Primary, client, route.WriteIP)
		}
		// Stale conntrack entries must never reach the former primary after a
		// role swap, even when some other route rule would allow those addresses.
		fmt.Fprintf(output, "  ip daddr %s drop\n  ct original ip daddr %s drop\n", route.WriteIP, route.WriteIP)
	}
}

func renderPostgreSQLDNAT(output *bytes.Buffer, routes []resolvedPostgreSQLRoute) {
	if len(routes) == 0 {
		return
	}
	output.WriteString(" chain postgresql_nat {\n  type nat hook prerouting priority -101; policy accept;\n")
	for _, route := range routes {
		for i, client := range route.Clients {
			fmt.Fprintf(output, "  iifname %q ip saddr %s ip daddr %s tcp dport 5432 dnat ip to %s\n",
				route.from[i], client, route.WriteIP, route.Primary)
		}
	}
	output.WriteString(" }\n")
}
