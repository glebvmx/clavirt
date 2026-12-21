package executor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/glebvmx/clavirt/internal/store"
)

const coldMigrationMetadataNS = "urn:clavirt:cold-migration:1"

type ColdMigrateTransferredFile = store.MigrationTransferredFile
type ColdMigrateTransferManifest = store.MigrationTransferManifest

func ColdMigrateDestinationObject(vmID, opID, rel string) (string, error) {
	return store.MigrationDestinationObject(vmID, opID, rel)
}

func shaText(text string) string { h := sha256.Sum256([]byte(text)); return hex.EncodeToString(h[:]) }

func definitionPlan(b store.MigrationBinding, opID string, m ColdMigrateTransferManifest) (ColdMigratePlan, string, map[string]string, error) {
	var p ColdMigratePlan
	if err := b.Validate(); err != nil {
		return p, "", nil, err
	}
	if err := json.Unmarshal(b.Plan, &p); err != nil {
		return p, "", nil, err
	}
	if m.OperationID != opID || m.PlanSHA256 != b.PlanSHA256 || len(m.Files) == 0 || len(m.Files) != len(p.Files) || p.Name != b.Name || p.UUID != b.LibvirtUUID {
		return p, "", nil, migrationOwnershipError("definition manifest does not match sealed operation/plan")
	}
	manifest := map[string]ColdMigrateTransferredFile{}
	for _, f := range m.Files {
		digest, err := hex.DecodeString(f.SHA256)
		if err != nil || len(digest) != 32 || strings.ToLower(f.SHA256) != f.SHA256 || f.Size < 0 {
			return p, "", nil, fmt.Errorf("invalid transferred artifact digest/size")
		}
		if _, ok := manifest[f.Rel]; ok {
			return p, "", nil, fmt.Errorf("duplicate transferred artifact")
		}
		manifest[f.Rel] = f
	}
	paths := map[string]string{}
	destSeen := map[string]bool{}
	namespace, err := m.NamespaceKey(opID)
	if err != nil {
		return p, "", nil, err
	}
	for _, f := range p.Files {
		if _, ok := manifest[f.DestRel]; !ok {
			return p, "", nil, fmt.Errorf("missing transferred dependency")
		}
		name, err := ColdMigrateDestinationObject(b.VmID, namespace, f.DestRel)
		if err != nil {
			return p, "", nil, err
		}
		if !filepath.IsAbs(f.SourceAbs) || filepath.Clean(f.SourceAbs) != f.SourceAbs || paths[f.SourceAbs] != "" || destSeen[name] {
			return p, "", nil, fmt.Errorf("ambiguous source/destination artifact")
		}
		paths[f.SourceAbs] = filepath.Join(b.DestRoot, name)
		destSeen[name] = true
	}
	manifestSHA, err := store.MigrationManifestSHA256(m)
	if err != nil {
		return p, "", nil, err
	}
	return p, manifestSHA, paths, nil
}

// Rewrite XML tokens, never basenames/substrings. Hidden backing dependencies
// stay in the complete manifest even when absent from inactive XML.
func scopedDefinitionXML(p ColdMigratePlan, paths map[string]string, opID, planSHA, manifestSHA string) (string, map[string]bool, error) {
	return scopedManagedDefinitionXML(p, paths, opID, planSHA, manifestSHA, false)
}

// Restore keeps captured migration provenance but replaces an earlier restore marker.
// Only declared artifact paths change; names, UUID and guest configuration survive.
func RestoreTargetDefinitionXML(text string, paths map[string]string, opID, artifactsSHA, filesSHA string) (string, error) {
	x, _, err := scopedManagedDefinitionXML(ColdMigratePlan{DomainXML: text}, paths, opID, artifactsSHA, filesSHA, true)
	return x, err
}

func scopedManagedDefinitionXML(p ColdMigratePlan, paths map[string]string, opID, planSHA, manifestSHA string, restore bool) (string, map[string]bool, error) {
	d := xml.NewDecoder(strings.NewReader(p.DomainXML))
	var buf bytes.Buffer
	e := xml.NewEncoder(&buf)
	stack := []string{}
	metadata := false
	refs := map[string]bool{}
	for _, dest := range paths {
		refs[dest] = false
	}
	namespace, element := coldMigrationMetadataNS, "migration"
	if restore {
		namespace, element = "urn:clavirt:cold-restore:1", "restore"
	}
	marker := xml.StartElement{Name: xml.Name{Space: namespace, Local: element}, Attr: []xml.Attr{{Name: xml.Name{Local: "operation"}, Value: opID}, {Name: xml.Name{Local: "plan"}, Value: planSHA}, {Name: xml.Name{Local: "manifest"}, Value: manifestSHA}}}
	writeMarker := func() error {
		if err := e.EncodeToken(marker); err != nil {
			return err
		}
		return e.EncodeToken(marker.End())
	}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, err
		}
		switch x := t.(type) {
		case xml.StartElement:
			if restore && x.Name.Space == namespace && len(stack) == 2 && stack[1] == "metadata" && x.Name.Local == element {
				if err = d.Skip(); err != nil {
					return "", nil, err
				}
				continue
			}
			if len(stack) == 0 && x.Name.Local != "domain" {
				return "", nil, fmt.Errorf("definition root is not domain")
			}
			if len(stack) > 128 || (!restore && x.Name.Space == coldMigrationMetadataNS) || (x.Name.Space != "" && !(len(stack) >= 2 && stack[1] == "metadata")) {
				return "", nil, fmt.Errorf("reserved/unsupported source metadata")
			}
			if len(stack) == 1 && x.Name.Local == "metadata" {
				metadata = true
			}
			for i, a := range x.Attr {
				if a.Name.Local == "file" {
					dest, ok := paths[a.Value]
					if !ok {
						return "", nil, fmt.Errorf("XML references undeclared source artifact")
					}
					x.Attr[i].Value = dest
					refs[dest] = true
				}
			}
			// Decoder represents prefix declarations with Space="xmlns". Preserve
			// the declaration spelling, not an artificial attribute namespace;
			// the encoder supplies default namespaces from resolved element names.
			attrs := make([]xml.Attr, 0, len(x.Attr))
			for _, a := range x.Attr {
				if a.Name.Space == "xmlns" {
					a.Name = xml.Name{Local: "xmlns:" + a.Name.Local}
				} else if a.Name.Space == "" && a.Name.Local == "xmlns" {
					continue
				}
				attrs = append(attrs, a)
			}
			x.Attr = attrs
			if err = e.EncodeToken(x); err != nil {
				return "", nil, err
			}
			if len(stack) == 2 && stack[1] == "os" && x.Name.Local == "nvram" {
				var text string
				if err = d.DecodeElement(&text, &x); err != nil {
					return "", nil, err
				}
				dest, ok := paths[strings.TrimSpace(text)]
				if !ok {
					return "", nil, fmt.Errorf("XML NVRAM is not a declared artifact")
				}
				if err = e.EncodeToken(xml.CharData(dest)); err != nil {
					return "", nil, err
				}
				if err = e.EncodeToken(x.End()); err != nil {
					return "", nil, err
				}
				refs[dest] = true
				continue
			}
			stack = append(stack, x.Name.Local)
			continue
		case xml.EndElement:
			if len(stack) == 2 && stack[1] == "metadata" {
				if err = writeMarker(); err != nil {
					return "", nil, err
				}
			}
			if len(stack) == 1 && !metadata {
				start := xml.StartElement{Name: xml.Name{Local: "metadata"}}
				if err = e.EncodeToken(start); err != nil {
					return "", nil, err
				}
				if err = writeMarker(); err != nil {
					return "", nil, err
				}
				if err = e.EncodeToken(start.End()); err != nil {
					return "", nil, err
				}
			}
			if len(stack) == 0 {
				return "", nil, fmt.Errorf("unbalanced XML")
			}
			stack = stack[:len(stack)-1]
		case xml.Directive:
			return "", nil, fmt.Errorf("XML directives unsupported")
		}
		if err = e.EncodeToken(t); err != nil {
			return "", nil, err
		}
	}
	required := 0
	for _, needed := range refs {
		if needed {
			required++
		}
	}
	if len(stack) != 0 || required == 0 {
		return "", nil, fmt.Errorf("incomplete definition XML")
	}
	if err := e.Flush(); err != nil {
		return "", nil, err
	}
	return buf.String(), refs, nil
}

func validateObservedDefinition(text, name, uuid, opID, planSHA, manifestSHA string, refs map[string]bool) error {
	d := xml.NewDecoder(strings.NewReader(text))
	stack := []string{}
	nameN, uuidN, markerN := 0, 0, 0
	seen := map[string]bool{}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch x := t.(type) {
		case xml.StartElement:
			if len(stack) == 0 && x.Name.Local != "domain" {
				return fmt.Errorf("observed root is not domain")
			}
			if len(stack) > 128 {
				return fmt.Errorf("observed XML nesting unsupported")
			}
			if len(stack) == 1 && (x.Name.Local == "name" || x.Name.Local == "uuid") {
				var value string
				if err = d.DecodeElement(&value, &x); err != nil {
					return err
				}
				if x.Name.Local == "name" {
					nameN++
					if value != name {
						return migrationOwnershipError("observed domain name changed")
					}
				} else {
					uuidN++
					if value != uuid {
						return migrationOwnershipError("observed domain UUID changed")
					}
				}
				continue
			}
			if x.Name.Space == coldMigrationMetadataNS {
				if x.Name.Local != "migration" || len(stack) != 2 || stack[1] != "metadata" {
					return fmt.Errorf("unexpected migration metadata")
				}
				a := map[string]string{}
				for _, v := range x.Attr {
					a[v.Name.Local] = v.Value
				}
				if a["operation"] != opID || a["plan"] != planSHA || a["manifest"] != manifestSHA {
					return migrationOwnershipError("destination definition belongs to another operation")
				}
				markerN++
			}
			for _, a := range x.Attr {
				if a.Name.Local == "file" {
					if _, ok := refs[a.Value]; !ok {
						return migrationOwnershipError("observed XML references unverified artifact")
					}
					seen[a.Value] = true
				}
			}
			if len(stack) == 2 && stack[1] == "os" && x.Name.Local == "nvram" {
				var value string
				if err = d.DecodeElement(&value, &x); err != nil {
					return err
				}
				value = strings.TrimSpace(value)
				if _, ok := refs[value]; !ok {
					return migrationOwnershipError("observed NVRAM path changed")
				}
				seen[value] = true
				continue
			}
			stack = append(stack, x.Name.Local)
		case xml.EndElement:
			if len(stack) == 0 {
				return fmt.Errorf("unbalanced observed XML")
			}
			stack = stack[:len(stack)-1]
		case xml.Directive:
			return fmt.Errorf("observed XML directive unsupported")
		}
	}
	for path, required := range refs {
		if required && !seen[path] {
			return migrationOwnershipError("destination definition lost required artifact")
		}
	}
	if nameN != 1 || uuidN != 1 || markerN != 1 || len(stack) != 0 {
		return migrationOwnershipError("incomplete destination definition witness")
	}
	return nil
}
