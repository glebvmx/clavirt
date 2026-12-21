package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const RestoreDefinitionIntentEvent = "restore_definition_intent"
const RestoreDefinitionEvent = "restore_target_defined"

// The full logical current VM/resources already live in RestoreBinding.
// NativeJSON retains its original cold XML/files/networks before replacement.
type RestoreDefinitionIntent struct {
	Schema         int             `json:"schema"`
	TargetSHA256   string          `json:"target_sha256"`
	MetadataSHA256 string          `json:"metadata_sha256"`
	DomainXML      string          `json:"domain_xml"`
	NativeJSON     json.RawMessage `json:"native_json"`
}
type RestoreDefinitionReceipt struct {
	Schema       int    `json:"schema"`
	TargetSHA256 string `json:"target_sha256"`
	IntentSHA256 string `json:"intent_sha256"`
	DomainXML    string `json:"domain_xml"`
	DomainSHA256 string `json:"domain_sha256"`
}

func RestoreDefinitionIntentSHA256(r RestoreDefinitionIntent) string {
	raw, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func (i RestoreDefinitionIntent) Validate(b RestoreBinding, a RestoreArtifactReceipt, r RestoreTargetReceipt) error {
	if err := r.Validate(r.OperationID, b, a); err != nil {
		return err
	}
	var native struct {
		NodeID        string            `json:"node_id"`
		HostUUID      string            `json:"host_uuid"`
		VMID          string            `json:"vm_id"`
		UUID          string            `json:"uuid"`
		Name          string            `json:"name"`
		Version       int               `json:"version"`
		DataProtected bool              `json:"data_protected"`
		State         string            `json:"state"`
		Persistent    bool              `json:"persistent"`
		Autostart     bool              `json:"autostart"`
		Once          bool              `json:"autostart_once"`
		XML           string            `json:"domain_xml"`
		Metadata      string            `json:"metadata_sha256"`
		CopyReady     bool              `json:"copy_ready"`
		Files         []json.RawMessage `json:"files"`
	}
	if len(i.NativeJSON) > 4<<20 || json.Unmarshal(i.NativeJSON, &native) != nil {
		return restoreError("invalid original native restore snapshot")
	}
	vm := b.CurrentOwner.SourceVM
	if i.Schema != 1 || i.TargetSHA256 != RestoreTargetSHA256(r) || i.MetadataSHA256 != a.CurrentMetadataSHA256 || native.Metadata != i.MetadataSHA256 || native.XML != i.DomainXML || native.NodeID != vm.NodeID || native.HostUUID != b.CurrentOwner.HostUUID || native.VMID != vm.VmID || native.UUID != vm.LibvirtUUID || native.Name != vm.LibvirtName || native.Version != vm.Version || !native.DataProtected || native.State != "shutoff" || !native.Persistent || native.Autostart || native.Once || native.CopyReady || len(native.Files) == 0 {
		return restoreError("original restore snapshot differs from current fenced owner")
	}
	var identity struct {
		Name string `xml:"name"`
		UUID string `xml:"uuid"`
	}
	if xml.Unmarshal([]byte(i.DomainXML), &identity) != nil || identity.Name != vm.LibvirtName || identity.UUID != vm.LibvirtUUID {
		return restoreError("original snapshot XML identity differs")
	}
	_, err := canonicalRestoreXML(i.DomainXML)
	return err
}
func (r RestoreDefinitionReceipt) Validate(i RestoreDefinitionIntent, target RestoreTargetReceipt) error {
	if r.Schema != 1 || r.TargetSHA256 != RestoreTargetSHA256(target) || r.IntentSHA256 != RestoreDefinitionIntentSHA256(i) || fmt.Sprintf("%x", sha256.Sum256([]byte(r.DomainXML))) != r.DomainSHA256 {
		return restoreError("restore definition proof misbound")
	}
	return CompareRestoreDefinitionXML(target.DomainXML, r.DomainXML)
}

// Same-node first profile: tolerate XML formatting/attribute/namespace spelling,
// never changes to disk-to-device mapping, UUID, CPU, network or guest config.
// Unsupported libvirt normalization refuses; no broad ignore-list or fallback.
func CompareRestoreDefinitionXML(expected, actual string) error {
	a, err := canonicalRestoreXML(expected)
	if err != nil {
		return err
	}
	b, err := canonicalRestoreXML(actual)
	if err != nil {
		return err
	}
	if a != b {
		return restoreError("restore definition differs from sealed target configuration")
	}
	return nil
}
func canonicalRestoreXML(text string) (string, error) {
	if len(text) == 0 || len(text) > 4<<20 {
		return "", restoreError("restore XML size invalid")
	}
	d := xml.NewDecoder(strings.NewReader(text))
	tokens := []any{}
	depth, roots := 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		switch x := t.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				if x.Name.Local != "domain" || x.Name.Space != "" {
					return "", restoreError("restore XML root invalid")
				}
			}
			depth++
			if depth > 128 {
				return "", restoreError("restore XML nesting invalid")
			}
			attrs := []xml.Attr{}
			seen := map[xml.Name]bool{}
			for _, attr := range x.Attr {
				if attr.Name.Space == "xmlns" || (attr.Name.Space == "" && attr.Name.Local == "xmlns") {
					continue
				}
				if seen[attr.Name] {
					return "", restoreError("restore XML duplicate attribute")
				}
				seen[attr.Name] = true
				attrs = append(attrs, attr)
			}
			sort.Slice(attrs, func(i, j int) bool {
				return attrs[i].Name.Space+"/"+attrs[i].Name.Local < attrs[j].Name.Space+"/"+attrs[j].Name.Local
			})
			tokens = append(tokens, struct {
				Kind  string
				Name  xml.Name
				Attrs []xml.Attr
			}{"start", x.Name, attrs})
		case xml.EndElement:
			depth--
			tokens = append(tokens, struct {
				Kind string
				Name xml.Name
			}{"end", x.Name})
		case xml.CharData:
			if v := strings.TrimSpace(string(x)); v != "" {
				tokens = append(tokens, v)
			}
		case xml.Directive, xml.ProcInst:
			return "", restoreError("restore XML directive unsupported")
		}
	}
	if depth != 0 || roots != 1 {
		return "", restoreError("incomplete restore XML")
	}
	raw, err := json.Marshal(tokens)
	return string(raw), err
}
func (s *Store) restoreDefinitionIntentLocked(id string) (RestoreDefinitionIntent, error) {
	var i RestoreDefinitionIntent
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreDefinitionIntentEvent).Scan(&raw); err != nil {
		return i, err
	}
	if err := json.Unmarshal([]byte(raw), &i); err != nil {
		return i, err
	}
	b, err := s.restoreBindingLocked(id)
	if err != nil {
		return i, err
	}
	a, err := s.restoreArtifactsLocked(id)
	if err != nil {
		return i, err
	}
	r, err := s.restoreTargetLocked(id)
	if err != nil {
		return i, err
	}
	return i, i.Validate(b, a, r)
}
func (s *Store) RestoreDefinitionIntent(id string) (RestoreDefinitionIntent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreDefinitionIntentLocked(id)
}
func (s *Store) restoreDefinitionLocked(id string) (RestoreDefinitionReceipt, error) {
	var r RestoreDefinitionReceipt
	var raw string
	if err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event=? ORDER BY id LIMIT 1`, id, RestoreDefinitionEvent).Scan(&raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	i, err := s.restoreDefinitionIntentLocked(id)
	if err != nil {
		return r, err
	}
	target, err := s.restoreTargetLocked(id)
	if err != nil {
		return r, err
	}
	return r, r.Validate(i, target)
}
func (s *Store) RestoreDefinition(id string) (RestoreDefinitionReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoreDefinitionLocked(id)
}
func (s *Store) PrepareRestoreDefinitionIntent(id string, b RestoreBinding, i RestoreDefinitionIntent) error {
	return s.updateRestoreDefinition(id, b, i, nil)
}
func (s *Store) RecordRestoreDefinition(id string, b RestoreBinding, r RestoreDefinitionReceipt) error {
	return s.updateRestoreDefinition(id, b, RestoreDefinitionIntent{}, &r)
}
func (s *Store) updateRestoreDefinition(id string, b RestoreBinding, i RestoreDefinitionIntent, r *RestoreDefinitionReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			s.db.Exec(`ROLLBACK`)
		}
	}()
	if err := s.checkRestoreClaimLocked(id, b, "running"); err != nil {
		return err
	}
	target, err := s.restoreTargetLocked(id)
	if err != nil {
		return err
	}
	ok, err := s.restoreCopyVerifiedLocked(id, target)
	if err != nil {
		return err
	}
	if !ok {
		return restoreError("definition requires verified target copy")
	}
	var raw []byte
	event := RestoreDefinitionIntentEvent
	if r == nil {
		a, err := s.restoreArtifactsLocked(id)
		if err != nil {
			return err
		}
		if err = i.Validate(b, a, target); err != nil {
			return err
		}
		prior, err := s.restoreDefinitionIntentLocked(id)
		if err == nil {
			if !backupSame(prior, i) {
				return restoreError("original restore snapshot cannot be replaced")
			}
			return nil
		}
		if err != sql.ErrNoRows {
			return err
		}
		raw, _ = json.Marshal(i)
	} else {
		i, err = s.restoreDefinitionIntentLocked(id)
		if err != nil {
			return err
		}
		if err = r.Validate(i, target); err != nil {
			return err
		}
		prior, err := s.restoreDefinitionLocked(id)
		if err == nil {
			if !backupSame(prior, *r) {
				return restoreError("restore definition proof cannot be replaced")
			}
			return nil
		}
		if err != sql.ErrNoRows {
			return err
		}
		raw, _ = json.Marshal(r)
		event = RestoreDefinitionEvent
	}
	if _, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, event, string(raw), float64(time.Now().UnixNano())/1e9); err != nil {
		return err
	}
	if err = s.backupCommitLocked(); err != nil {
		return err
	}
	done = true
	return nil
}
