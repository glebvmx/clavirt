package libvirtbackend

import (
	"fmt"
	"strconv"
)

// This archive-only profile records an existing managed bridge definition.
// It does not create a bridge or relax migration's external-topology gate.
func backupBridgeNetwork(bridge, text string) (string, error) {
	if bridge == "" || len(bridge) > 15 || len(text) > 256<<10 {
		return "", fmt.Errorf("invalid backup bridge scope")
	}
	x, err := parseCopyNetworkXML(text)
	if err != nil || x.XMLName.Space != "" || x.XMLName.Local != "network" || x.Text != "" {
		return "", fmt.Errorf("invalid backup bridge definition")
	}
	if len(x.Attrs) > 1 {
		return "", fmt.Errorf("duplicate or unsupported backup bridge attributes")
	}
	for _, a := range x.Attrs {
		if a.Name.Space != "" || a.Name.Local != "connections" {
			return "", fmt.Errorf("unsupported backup bridge attributes")
		}
		if _, err := strconv.ParseUint(a.Value, 10, 64); err != nil {
			return "", fmt.Errorf("invalid bridge connection metadata")
		}
	}
	seen := map[string]bool{}
	name := ""
	for _, c := range x.Children {
		kind := c.XMLName.Local
		if c.XMLName.Space != "" || seen[kind] || len(c.Children) != 0 {
			return "", fmt.Errorf("unsupported or duplicate bridge metadata")
		}
		seen[kind] = true
		switch kind {
		case "name", "uuid":
			if len(c.Attrs) != 0 || c.Text == "" {
				return "", fmt.Errorf("invalid bridge identity metadata")
			}
			if kind == "name" {
				name = c.Text
			}
		case "forward":
			if len(c.Attrs) != 1 || c.attr("mode") != "bridge" || c.Text != "" {
				return "", fmt.Errorf("only simple managed bridge backup is supported")
			}
		case "bridge":
			if len(c.Attrs) != 1 || c.attr("name") != bridge || c.Text != "" {
				return "", fmt.Errorf("backup bridge identity differs")
			}
		case "mac":
			if len(c.Attrs) != 1 || c.attr("address") == "" || c.Text != "" {
				return "", fmt.Errorf("invalid managed bridge MAC metadata")
			}
		default:
			return "", fmt.Errorf("unsupported managed bridge topology")
		}
	}
	if !archiveID.MatchString(name) || !seen["bridge"] || !seen["forward"] {
		return "", fmt.Errorf("incomplete managed bridge backup definition")
	}
	return name, nil
}
