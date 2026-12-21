package vpc

import (
	"fmt"
	"net/netip"
)

var privateIPv4 = [...]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// CheckCIDR validates a private IPv4 range against all conflicting ranges
// held by the node's authority, including ranges reserved by pending intents.
func CheckCIDR(cidr string, occupied []netip.Prefix) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() || prefix.Masked() != prefix || prefix.String() != cidr || prefix.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("expected a canonical IPv4 CIDR with at least two host addresses")
	}

	private := false
	for _, network := range privateIPv4 {
		if prefix.Bits() >= network.Bits() && network.Contains(prefix.Addr()) {
			private = true
			break
		}
	}
	if !private {
		return netip.Prefix{}, fmt.Errorf("CIDR must fit inside one RFC 1918 range")
	}

	for _, other := range occupied {
		if !other.IsValid() || !other.Addr().Is4() {
			return netip.Prefix{}, fmt.Errorf("invalid node IPv4 reservation")
		}
		if prefix.Overlaps(other) {
			return netip.Prefix{}, fmt.Errorf("CIDR %s overlaps reserved range %s", prefix, other)
		}
	}
	return prefix, nil
}

// CheckSubnet enforces that the child range fits inside its parent and does
// not overlap any previously reserved sibling subnet.
func CheckSubnet(parent netip.Prefix, cidr string, siblings []netip.Prefix) (netip.Prefix, error) {
	if _, err := CheckCIDR(parent.String(), nil); err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid parent VPC range: %w", err)
	}
	prefix, err := CheckCIDR(cidr, siblings)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Bits() < parent.Bits() || !parent.Contains(prefix.Addr()) {
		return netip.Prefix{}, fmt.Errorf("subnet %s is outside VPC %s", prefix, parent)
	}
	return prefix, nil
}

// NextAddress chooses the first usable unreserved IPv4. The subnet's gateway
// is the first host address. Callers must reserve the result in the same
// transaction that loaded the occupied addresses.
func NextAddress(subnet netip.Prefix, occupied map[netip.Addr]struct{}) (netip.Addr, error) {
	if _, err := CheckCIDR(subnet.String(), nil); err != nil {
		return netip.Addr{}, fmt.Errorf("invalid subnet: %w", err)
	}
	for address := subnet.Addr().Next().Next(); subnet.Contains(address.Next()); address = address.Next() {
		if _, used := occupied[address]; !used {
			return address, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("subnet %s has no free addresses", subnet)
}
