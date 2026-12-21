package libvirtbackend

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/glebvmx/clavirt/internal/executor"
)

// CopyNetworkProfile is private operator configuration, never caller XML.
// It changes only a prepared copy's single persistent NIC while the VM is OFF.
var copyNetworkName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

type CopyNetworkProfile struct {
	Source              LocalBackupSource `json:"source"`
	UUID                string            `json:"uuid"`
	Name                string            `json:"name"`
	ExpectedVersion     int               `json:"expected_version"`
	BeforeXML           string            `json:"before_xml"`
	MAC                 string            `json:"mac"`
	TargetNetwork       string            `json:"target_network"`
	TargetNetworkSHA256 string            `json:"target_network_sha256"`
	TargetLink          string            `json:"target_link"`
	// Private operator opt-in for a pinned NAT network; default remains isolated.
	AllowNAT bool `json:"allow_nat,omitempty"`
}

type copyNetworkXML struct {
	XMLName  xml.Name
	Attrs    []xml.Attr       `xml:",any,attr"`
	Text     string           `xml:",chardata"`
	Children []copyNetworkXML `xml:",any"`
}

func (n *copyNetworkXML) attr(k string) string {
	for _, a := range n.Attrs {
		if a.Name.Space == "" && a.Name.Local == k {
			return a.Value
		}
	}
	return ""
}
func (n *copyNetworkXML) set(k, v string) {
	for i := range n.Attrs {
		if n.Attrs[i].Name.Space == "" && n.Attrs[i].Name.Local == k {
			n.Attrs[i].Value = v
			return
		}
	}
	n.Attrs = append(n.Attrs, xml.Attr{Name: xml.Name{Local: k}, Value: v})
}
func (n *copyNetworkXML) all(k string) []*copyNetworkXML {
	var out []*copyNetworkXML
	for i := range n.Children {
		if n.Children[i].XMLName.Space == "" && n.Children[i].XMLName.Local == k {
			out = append(out, &n.Children[i])
		}
	}
	return out
}
func (n *copyNetworkXML) one(k string) (*copyNetworkXML, error) {
	a := n.all(k)
	if len(a) != 1 {
		return nil, fmt.Errorf("copy network XML requires one %s", k)
	}
	return a[0], nil
}
func parseCopyNetworkXML(raw string) (copyNetworkXML, error) {
	var n copyNetworkXML
	if len(raw) == 0 || len(raw) > 2<<20 || strings.Contains(raw, "<!") {
		return n, fmt.Errorf("copy network XML exceeds supported shape")
	}
	d := xml.NewDecoder(strings.NewReader(raw))
	if err := d.Decode(&n); err != nil {
		return n, fmt.Errorf("copy network XML invalid")
	}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, fmt.Errorf("copy network XML trailing input")
		}
		s, ok := t.(xml.CharData)
		if !ok || strings.TrimSpace(string(s)) != "" {
			return n, fmt.Errorf("copy network XML trailing input")
		}
	}
	count := 0
	var normalize func(*copyNetworkXML, int) error
	normalize = func(v *copyNetworkXML, depth int) error {
		count++
		if count > 4096 || depth > 32 {
			return fmt.Errorf("copy network XML resource bound")
		}
		if strings.TrimSpace(v.Text) == "" {
			v.Text = ""
		}
		var attrs []xml.Attr
		for _, a := range v.Attrs {
			if a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns" {
				continue
			}
			attrs = append(attrs, a)
		}
		v.Attrs = attrs
		sort.Slice(v.Attrs, func(i, j int) bool {
			a, b := v.Attrs[i].Name, v.Attrs[j].Name
			return a.Space+"/"+a.Local < b.Space+"/"+b.Local
		})
		for i := range v.Children {
			if err := normalize(&v.Children[i], depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := normalize(&n, 0); err != nil {
		return n, err
	}
	return n, nil
}
func copyNetworkNIC(n *copyNetworkXML) (*copyNetworkXML, error) {
	d, err := n.one("devices")
	if err != nil {
		return nil, err
	}
	return d.one("interface")
}
func copyNetworkLink(n *copyNetworkXML) (string, error) {
	links := n.all("link")
	if len(links) == 0 {
		return "up", nil
	}
	if len(links) != 1 || len(links[0].Attrs) != 1 || len(links[0].Children) != 0 || links[0].Text != "" {
		return "", fmt.Errorf("unsupported copy NIC link")
	}
	s := links[0].attr("state")
	if s != "up" && s != "down" {
		return "", fmt.Errorf("unsupported copy NIC link state")
	}
	return s, nil
}
func setCopyNetworkLink(n *copyNetworkXML, link string) {
	if a := n.all("link"); len(a) == 1 {
		a[0].set("state", link)
	} else {
		n.Children = append(n.Children, copyNetworkXML{XMLName: xml.Name{Local: "link"}, Attrs: []xml.Attr{{Name: xml.Name{Local: "state"}, Value: link}}})
	}
}
func (p CopyNetworkProfile) trees() (copyNetworkXML, copyNetworkXML, error) {
	before, err := parseCopyNetworkXML(p.BeforeXML)
	if err != nil {
		return before, before, err
	}
	after, err := parseCopyNetworkXML(p.BeforeXML)
	if err != nil {
		return before, after, err
	}
	nic, err := copyNetworkNIC(&after)
	if err != nil {
		return before, after, err
	}
	source, err := nic.one("source")
	if err != nil {
		return before, after, err
	}
	source.set("network", p.TargetNetwork)
	setCopyNetworkLink(nic, p.TargetLink)
	return before, after, nil
}
func (p CopyNetworkProfile) Validate() error {
	if p.AllowNAT && p.TargetLink != "up" {
		return fmt.Errorf("NAT opt-in requires an explicit link-up transition")
	}
	id, err := executor.ParseAllowHostMutateUUID(p.UUID)
	mac, me := net.ParseMAC(p.MAC)
	if err != nil || id != p.UUID || p.Source.Validate() != nil || p.Name == "" || p.ExpectedVersion < 1 || me != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != p.MAC || !copyHash.MatchString(p.TargetNetworkSHA256) || !copyNetworkName.MatchString(p.TargetNetwork) || p.TargetLink != "up" && p.TargetLink != "down" {
		return fmt.Errorf("invalid copy network binding")
	}
	var g copyGuest
	if xml.Unmarshal([]byte(p.BeforeXML), &g) != nil || g.UUID != p.UUID || g.Name != p.Name || len(g.NICs) != 1 || len(g.Disks) != 2 {
		return fmt.Errorf("copy network must pin one prepared-copy NIC and two disks")
	}
	disk, seed := false, false
	for _, d := range g.Disks {
		if d.Type != "file" {
			return fmt.Errorf("copy network disk type unsupported")
		}
		switch d.Source.File {
		case filepath.Join(p.Source.Root, "copy-"+p.UUID+"-disk.qcow2"):
			disk = d.Device == "disk" && d.Driver.Type == "qcow2" && d.Readonly == nil
		case filepath.Join(p.Source.Root, "copy-"+p.UUID+"-cidata.iso"):
			seed = d.Device == "cdrom" && d.Driver.Type == "raw" && d.Readonly != nil
		default:
			return fmt.Errorf("copy network references non-copy disk")
		}
	}
	if !disk || !seed {
		return fmt.Errorf("copy network disk binding differs")
	}
	before, _, err := p.trees()
	if err != nil {
		return err
	}
	if before.XMLName.Space != "" || before.XMLName.Local != "domain" {
		return fmt.Errorf("copy network root invalid")
	}
	n, err := copyNetworkNIC(&before)
	if err != nil {
		return err
	}
	m, err := n.one("mac")
	if err != nil {
		return err
	}
	s, err := n.one("source")
	if err != nil {
		return err
	}
	link, err := copyNetworkLink(n)
	if err != nil || n.attr("type") != "network" || m.attr("address") != p.MAC || len(s.Attrs) != 1 || s.attr("network") == "" || len(s.Children) != 0 || s.Text != "" || s.attr("network") == p.TargetNetwork && link == p.TargetLink {
		return fmt.Errorf("copy network NIC binding or transition invalid")
	}
	return nil
}
func (p CopyNetworkProfile) Binding() executor.CopyNetworkBinding {
	raw, _ := json.Marshal(p)
	return executor.CopyNetworkBinding{ProfileSHA256: seedHash(raw), VMID: p.UUID, UUID: p.UUID, Name: p.Name, NodeID: p.Source.ID, HostUUID: p.Source.HostUUID, ExpectedVersion: p.ExpectedVersion, BeforeXMLSHA256: seedHash([]byte(p.BeforeXML)), TargetNetwork: p.TargetNetwork, MAC: p.MAC}
}

type CopyNetworkNode interface {
	Guard() error // observed host, persistent OFF, no autostart/once, peer resources
	XML() (string, error)
	NetworkXML(string) (string, error)    // unique active persistent managed network
	UpdateNIC(string, func() error) error // CONFIG only; never LIVE, define, start or host network creation
}
type configuredCopyNetwork struct {
	profile CopyNetworkProfile
	node    CopyNetworkNode
}

func NewConfiguredCopyNetwork(p CopyNetworkProfile, node CopyNetworkNode) (executor.ConfiguredCopyNetwork, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if node == nil {
		return nil, fmt.Errorf("copy network node required")
	}
	return &configuredCopyNetwork{p, node}, nil
}
func (p *configuredCopyNetwork) Binding() executor.CopyNetworkBinding { return p.profile.Binding() }
func (p *configuredCopyNetwork) check(ctx context.Context, claim func() error) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := claim(); err != nil {
		return "", err
	}
	if err := p.node.Guard(); err != nil {
		return "", err
	}
	raw, err := p.node.NetworkXML(p.profile.TargetNetwork)
	if err != nil {
		return "", err
	}
	hash, err := executor.ColdMigrateNetworkFingerprint("network", p.profile.TargetNetwork, raw)
	if err != nil || hash != p.profile.TargetNetworkSHA256 {
		return "", fmt.Errorf("copy target network drift")
	}
	var n struct {
		Forward []struct {
			Mode string `xml:"mode,attr"`
		} `xml:"forward"`
	}
	if xml.Unmarshal([]byte(raw), &n) != nil {
		return "", fmt.Errorf("copy target network invalid")
	}
	if p.profile.TargetLink == "up" {
		if p.profile.AllowNAT {
			if len(n.Forward) != 1 || n.Forward[0].Mode != "nat" {
				return "", fmt.Errorf("copy NAT opt-in requires exactly one pinned NAT forward")
			}
		} else if len(n.Forward) != 0 {
			return "", fmt.Errorf("copy link up requires isolated target network without forward")
		}
	}
	return p.node.XML()
}
func (p *configuredCopyNetwork) isAfter(raw string) bool {
	_, expected, err := p.profile.trees()
	if err != nil {
		return false
	}
	actual, err := parseCopyNetworkXML(raw)
	if err != nil {
		return false
	}
	// Libvirt may omit an explicit default UP link. Normalize only this one NIC's
	// link representation; preserve every other XML value, device and ordering.
	for _, root := range []*copyNetworkXML{&expected, &actual} {
		n, e := copyNetworkNIC(root)
		if e != nil {
			return false
		}
		link, e := copyNetworkLink(n)
		if e != nil || link != p.profile.TargetLink {
			return false
		}
		var children []copyNetworkXML
		for _, v := range n.Children {
			if v.XMLName.Space != "" || v.XMLName.Local != "link" {
				children = append(children, v)
			}
		}
		n.Children = children
	}
	return reflect.DeepEqual(expected, actual)
}
func (p *configuredCopyNetwork) Preview(ctx context.Context) (map[string]any, error) {
	raw, err := p.check(ctx, func() error { return nil })
	if err != nil {
		return nil, err
	}
	if seedHash([]byte(raw)) != p.Binding().BeforeXMLSHA256 {
		return nil, fmt.Errorf("copy network preimage drift")
	}
	return map[string]any{"profile_sha256": p.Binding().ProfileSHA256, "configuration_only": true, "execution_granted": false}, nil
}
func (p *configuredCopyNetwork) Run(ctx context.Context, _ string, resume bool, claim func() error) error {
	raw, err := p.check(ctx, claim)
	if err != nil {
		return err
	}
	if resume {
		if !p.isAfter(raw) {
			return fmt.Errorf("copy network outcome unknown; verify-only resume retains original fence")
		}
		return nil
	}
	if seedHash([]byte(raw)) != p.Binding().BeforeXMLSHA256 {
		return fmt.Errorf("copy network preimage drift")
	}
	_, after, err := p.profile.trees()
	if err != nil {
		return err
	}
	nic, err := copyNetworkNIC(&after)
	if err != nil {
		return err
	}
	fragment, err := xml.Marshal(nic)
	if err != nil {
		return err
	}
	// Recheck the complete preimage and original claim immediately before dispatch.
	raw, err = p.check(ctx, claim)
	if err != nil {
		return err
	}
	if seedHash([]byte(raw)) != p.Binding().BeforeXMLSHA256 {
		return fmt.Errorf("copy network preimage drift before dispatch")
	}
	dispatchGuard := func() error {
		observed, e := p.check(ctx, claim)
		if e != nil {
			return e
		}
		if seedHash([]byte(observed)) != p.Binding().BeforeXMLSHA256 {
			return fmt.Errorf("copy network preimage drift at dispatch")
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		return claim()
	}
	if err = p.node.UpdateNIC(string(fragment), dispatchGuard); err != nil {
		return fmt.Errorf("copy NIC update outcome unknown")
	}
	raw, err = p.check(ctx, claim)
	if err != nil {
		return err
	}
	if !p.isAfter(raw) {
		return fmt.Errorf("copy network full definition readback differs")
	}
	return nil
}
