package executor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/glebvmx/clavirt/internal/store"
)

// Only hashes enter the sealed plan; network XML is never journaled or echoed.
type ColdMigrateNetworkFact struct {
	Kind   string `json:"kind"`
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
}

func CheckColdMigrateNetworks(facts []ColdMigrateNetworkFact, reader ColdMigrateNetworkReader) error {
	if len(facts) > 64 {
		return fmt.Errorf("too many migration networks")
	}
	seen := map[string]bool{}
	for _, fact := range facts {
		key := fact.Kind + "/" + fact.Source
		if reader == nil || seen[key] || fact.Source == "" || (fact.Kind != "network" && fact.Kind != "bridge") || !migrationNetworkSHA.MatchString(fact.SHA256) {
			return fmt.Errorf("invalid migration network fact")
		}
		seen[key] = true
		text, err := reader(fact.Kind, fact.Source)
		if err != nil {
			return fmt.Errorf("migration destination network unavailable")
		}
		hash, err := ColdMigrateNetworkFingerprint(fact.Kind, fact.Source, text)
		if err != nil {
			return err
		}
		if hash != fact.SHA256 {
			return migrationOwnershipError("migration network definition differs from sealed source")
		}
	}
	return nil
}

func (e *Executor) checkPreparedMigrationDestination(b store.MigrationBinding) error {
	// recoveryNode checks the exact sealed config, physical pin and readiness;
	// it does not resume an operation or change destination state.
	node, err := e.recoveryNode(b)
	if err != nil {
		return err
	}
	return node.Close()
}

// Reader must prove a unique active/persistent libvirt-managed network. A bare
// host bridge is not evidence of compatible addressing, forwarding and DHCP.
type ColdMigrateNetworkReader func(kind, source string) (string, error)

var migrationNetworkSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

func CollectColdMigrateNetworks(domainXML string, reader ColdMigrateNetworkReader) ([]ColdMigrateNetworkFact, error) {
	var spec struct {
		XMLName    xml.Name
		Interfaces []struct {
			Kind   string `xml:"type,attr"`
			Source struct {
				Network string `xml:"network,attr"`
				Bridge  string `xml:"bridge,attr"`
			} `xml:"source"`
		} `xml:"devices>interface"`
	}
	if len(domainXML) > 2<<20 || xml.Unmarshal([]byte(domainXML), &spec) != nil || spec.XMLName.Local != "domain" || len(spec.Interfaces) > 64 {
		return nil, fmt.Errorf("invalid migration network references")
	}
	seen := map[string]bool{}
	var facts []ColdMigrateNetworkFact
	for _, nic := range spec.Interfaces {
		source := nic.Source.Network
		if nic.Kind == "bridge" {
			source = nic.Source.Bridge
		}
		if (nic.Kind != "network" && nic.Kind != "bridge") || source == "" || reader == nil {
			return nil, fmt.Errorf("migration network evidence unavailable or unsupported")
		}
		key := nic.Kind + "/" + source
		if seen[key] {
			continue
		}
		seen[key] = true
		text, err := reader(nic.Kind, source)
		if err != nil {
			return nil, fmt.Errorf("migration network observation unavailable")
		}
		hash, err := ColdMigrateNetworkFingerprint(nic.Kind, source, text)
		if err != nil {
			return nil, err
		}
		facts = append(facts, ColdMigrateNetworkFact{Kind: nic.Kind, Source: source, SHA256: hash})
	}
	sort.Slice(facts, func(i, j int) bool { return facts[i].Kind+"/"+facts[i].Source < facts[j].Kind+"/"+facts[j].Source })
	return facts, nil
}

// Preserve every XML semantic except per-node network UUID/bridge MAC and the
// transient root connection count. Namespace extensions are unsupported. Exact
// definitions deliberately over-reject rather than invent network equivalence.
func ColdMigrateNetworkFingerprint(kind, source, text string) (string, error) {
	var spec struct {
		XMLName xml.Name
		Name    string `xml:"name"`
		Bridge  struct {
			Name string `xml:"name,attr"`
		} `xml:"bridge"`
		Forward struct {
			Mode string `xml:"mode,attr"`
		} `xml:"forward"`
	}
	if len(text) == 0 || len(text) > 256<<10 || xml.Unmarshal([]byte(text), &spec) != nil || spec.XMLName.Local != "network" || spec.Name == "" || spec.Bridge.Name == "" {
		return "", fmt.Errorf("migration network definition invalid")
	}
	if (kind != "network" && kind != "bridge") || (kind == "network" && source != spec.Name) || (kind == "bridge" && source != spec.Bridge.Name) {
		return "", fmt.Errorf("migration network identity mismatched")
	}
	switch spec.Forward.Mode {
	case "", "nat", "route", "open":
	default:
		return "", fmt.Errorf("external network topology unsupported for migration")
	}
	decoder := xml.NewDecoder(strings.NewReader(text))
	var out bytes.Buffer
	encoder := xml.NewEncoder(&out)
	depth := 0
	rootSeen := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("migration network XML invalid")
		}
		switch t := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				if rootSeen {
					return "", fmt.Errorf("multiple network documents")
				}
				rootSeen = true
			}
			if t.Name.Space != "" {
				return "", fmt.Errorf("network namespace unsupported")
			}
			if depth == 1 && (t.Name.Local == "uuid" || t.Name.Local == "mac") {
				if err := decoder.Skip(); err != nil {
					return "", err
				}
				continue
			}
			attrs := make([]xml.Attr, 0, len(t.Attr))
			for _, a := range t.Attr {
				if a.Name.Space != "" || a.Name.Local == "xmlns" {
					return "", fmt.Errorf("network namespace unsupported")
				}
				if depth == 0 && a.Name.Local == "connections" {
					continue
				}
				attrs = append(attrs, a)
			}
			sort.Slice(attrs, func(i, j int) bool { return attrs[i].Name.Local < attrs[j].Name.Local })
			t.Attr = attrs
			if err := encoder.EncodeToken(t); err != nil {
				return "", err
			}
			depth++
		case xml.EndElement:
			depth--
			if err := encoder.EncodeToken(t); err != nil {
				return "", err
			}
		case xml.CharData:
			if s := strings.TrimSpace(string(t)); s != "" {
				if depth == 0 {
					return "", fmt.Errorf("trailing network data")
				}
				if err := encoder.EncodeToken(xml.CharData(s)); err != nil {
					return "", err
				}
			}
		case xml.Comment:
		default:
			return "", fmt.Errorf("network XML declaration/directive unsupported")
		}
	}
	if !rootSeen || depth != 0 {
		return "", fmt.Errorf("incomplete network XML")
	}
	if err := encoder.Flush(); err != nil {
		return "", err
	}
	hash := sha256.Sum256(out.Bytes())
	return hex.EncodeToString(hash[:]), nil
}
