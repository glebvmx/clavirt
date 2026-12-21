package libvirtbackend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/securitygroup"
)

func sgXMLHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
func sgLinkStable(raw string) (string, error) {
	root, err := parseCopyNetworkXML(raw)
	if err != nil {
		return "", err
	}
	nic, err := copyNetworkNIC(&root)
	if err != nil {
		return "", err
	}
	var children []copyNetworkXML
	for _, child := range nic.Children {
		if child.XMLName.Space != "" || child.XMLName.Local != "link" {
			children = append(children, child)
		}
	}
	nic.Children = children
	data, err := json.Marshal(root)
	if err != nil {
		return "", err
	}
	return sgXMLHash(string(data)), nil
}

// Network source portid is runtime allocation metadata, not network/TAP authority.
// Every other element and attribute (including source network/bridge) stays bound.
func sgLinkNetworkStable(raw string) (string, string, error) {
	root, err := parseCopyNetworkXML(raw)
	if err != nil {
		return "", "", err
	}
	nic, err := copyNetworkNIC(&root)
	if err != nil {
		return "", "", err
	}
	if nic.attr("type") != "network" {
		return "", "", nil
	}
	source, err := nic.one("source")
	if err != nil {
		return "", "", err
	}
	id := source.attr("portid")
	if id == "" {
		return "", "", fmt.Errorf("native network port UUID required")
	}
	var attrs []xml.Attr
	for _, a := range source.Attrs {
		if a.Name.Space != "" || a.Name.Local != "portid" {
			attrs = append(attrs, a)
		}
	}
	source.Attrs = attrs
	var children []copyNetworkXML
	for _, c := range nic.Children {
		if c.XMLName.Space != "" || c.XMLName.Local != "link" {
			children = append(children, c)
		}
	}
	nic.Children = children
	data, err := json.Marshal(root)
	if err != nil {
		return "", "", err
	}
	return id, sgXMLHash(string(data)), nil
}
func (r *sgPortReader) LinkSnapshot(ctx context.Context, vm domain.VmRecord) (securitygroup.LinkSnapshot, error) {
	var source sgDomainObservation
	b, err := r.readPort(ctx, vm, false, &source)
	if err != nil {
		return securitygroup.LinkSnapshot{}, err
	}
	return sgBoundLink(vm, b, source)
}

func sgBoundLink(vm domain.VmRecord, b securitygroup.Binding, source sgDomainObservation) (securitygroup.LinkSnapshot, error) {
	var out securitygroup.LinkSnapshot
	_, network, down, err := sgPortXML(source.InactiveXML, vm, false)
	if err != nil || !down || network != b.Network {
		return out, fmt.Errorf("native port needs unchanged closed persistent NIC")
	}
	stable, err := sgLinkStable(source.LiveXML)
	if err != nil {
		return out, err
	}
	portID, portStable, err := sgLinkNetworkStable(source.LiveXML)
	if err != nil {
		return out, err
	}
	out = securitygroup.LinkSnapshot{Binding: b, LiveSHA256: sgXMLHash(source.LiveXML), PersistentSHA256: sgXMLHash(source.InactiveXML), StableSHA256: stable, RuntimePortID: portID, PortStableSHA256: portStable}
	return out, out.Validate()
}

// Build only this NIC's fragment from the exact observed live XML. No client
// XML, device, source, MAC, storage or persistent definition is accepted.
func sgLinkFragment(raw string, vm domain.VmRecord, before securitygroup.LinkSnapshot, down bool) (string, error) {
	dev, network, state, err := sgPortXML(raw, vm, true)
	if err != nil || dev != before.Binding.Device || network != before.Binding.Network || state != before.Binding.LinkDown || sgXMLHash(raw) != before.LiveSHA256 {
		return "", fmt.Errorf("native link preimage differs")
	}
	root, err := parseCopyNetworkXML(raw)
	if err != nil {
		return "", err
	}
	nic, err := copyNetworkNIC(&root)
	if err != nil {
		return "", err
	}
	target := "up"
	if down {
		target = "down"
	}
	setCopyNetworkLink(nic, target)
	data, err := xml.Marshal(nic)
	return string(data), err
}
