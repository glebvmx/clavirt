package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"sort"
	"strconv"

	"github.com/glebvmx/clavirt/internal/store"
	"github.com/glebvmx/clavirt/internal/vpc"
)

const subnetOwnerNamespace = "urn:clavirt:vpc:v1"

var projectNetworkID = regexp.MustCompile(`^net-[a-f0-9]{32}$`)
var projectNetworkAuthority = regexp.MustCompile(`^[a-f0-9]{64}$`)

type projectSubnetDefinition struct {
	name      string
	id        string
	bridge    string
	authority string
	parent    string
	gateway   netip.Prefix
}

func desiredProjectSubnet(authority string, network store.ProjectNetwork) (projectSubnetDefinition, error) {
	var out projectSubnetDefinition
	if !projectNetworkID.MatchString(network.ID) || !projectNetworkID.MatchString(network.VPCID) ||
		network.ID == network.VPCID || !projectNetworkAuthority.MatchString(authority) ||
		network.Version < 1 {
		return out, fmt.Errorf("invalid project subnet identity or authority")
	}
	prefix, err := vpc.CheckCIDR(network.CIDR, nil)
	if err != nil {
		return out, err
	}
	h := network.ID[4:]
	uuid := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	return projectSubnetDefinition{
		name: network.ID, id: uuid, bridge: "cv" + h[:13], authority: authority, parent: network.VPCID,
		gateway: netip.PrefixFrom(prefix.Addr().Next(), prefix.Bits()),
	}, nil
}

// libvirt owns the L2 bridge and gateway. Mode open leaves forwarding and
// filtering to Clavirt without enabling IP forwarding or installing a second
// firewall. DNS and DHCP stay disabled.
func (d projectSubnetDefinition) text() string {
	return fmt.Sprintf(`<network ipv6='no'>
<name>%s</name>
<uuid>%s</uuid>
<metadata><vpc:subnet xmlns:vpc='%s' authority='%s' vpc='%s'/></metadata>
<forward mode='open'/>
<bridge name='%s' stp='off' delay='0'/>
<dns enable='no'/>
<ip family='ipv4' address='%s' prefix='%d'/>
</network>`, d.name, d.id, subnetOwnerNamespace, d.authority, d.parent, d.bridge, d.gateway.Addr(), d.gateway.Bits())
}

func (d projectSubnetDefinition) verify(raw string) error {
	observed, err := parseCopyNetworkXML(raw)
	if err != nil {
		return fmt.Errorf("subnet XML unavailable: %w", err)
	}
	expected, err := parseCopyNetworkXML(d.text())
	if err != nil {
		return err
	}
	if err := normalizeSubnetXML(&observed); err != nil {
		return err
	}
	if err := normalizeSubnetXML(&expected); err != nil {
		return err
	}
	if !reflect.DeepEqual(observed, expected) {
		return fmt.Errorf("subnet XML differs from its exact owned definition")
	}
	return nil
}

// normalizeSubnetXML accepts libvirt's equivalent IPv4 prefix spelling and
// its generated bridge MAC and connection counter. Unexpected capabilities
// and ownership metadata are preserved for the exact comparison.
func normalizeSubnetXML(tree *copyNetworkXML) error {
	filterAttrs := func(node *copyNetworkXML, ignore func(xml.Attr) bool) {
		var keep []xml.Attr
		for _, a := range node.Attrs {
			if !ignore(a) {
				keep = append(keep, a)
			}
		}
		node.Attrs = keep
	}
	filterAttrs(tree, func(a xml.Attr) bool {
		if a.Name.Space != "" {
			return false
		}
		switch a.Name.Local {
		case "ipv6":
			return a.Value == "no"
		case "connections":
			_, err := strconv.ParseUint(a.Value, 10, 32)
			return err == nil
		default:
			return false
		}
	})
	children := make([]copyNetworkXML, 0, len(tree.Children))
	macs := 0
	for _, child := range tree.Children {
		if child.XMLName == (xml.Name{Local: "mac"}) {
			macs++
			mac, err := net.ParseMAC(child.attr("address"))
			if macs > 1 || err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" ||
				len(child.Attrs) != 1 || len(child.Children) != 0 || child.Text != "" {
				return fmt.Errorf("invalid generated subnet MAC")
			}
			continue
		}
		if child.XMLName == (xml.Name{Local: "ip"}) {
			if maskText := child.attr("netmask"); maskText != "" && child.attr("prefix") == "" {
				mask := net.ParseIP(maskText).To4()
				bits, size := net.IPMask(mask).Size()
				if size != 32 {
					return fmt.Errorf("invalid subnet netmask")
				}
				filterAttrs(&child, func(a xml.Attr) bool { return a.Name == (xml.Name{Local: "netmask"}) })
				child.set("prefix", strconv.Itoa(bits))
			}
			if child.attr("family") == "" {
				child.set("family", "ipv4")
			}
			sort.Slice(child.Attrs, func(i, j int) bool {
				a, b := child.Attrs[i].Name, child.Attrs[j].Name
				return a.Space+"/"+a.Local < b.Space+"/"+b.Local
			})
		}
		children = append(children, child)
	}
	sort.SliceStable(children, func(i, j int) bool {
		a, b := children[i].XMLName, children[j].XMLName
		return a.Space+"/"+a.Local < b.Space+"/"+b.Local
	})
	tree.Children = children
	return nil
}
