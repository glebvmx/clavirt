package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"
)

// copyDefinitionLayout places only the observed libvirt-formatted elements in
// their output positions. It edits the EXPECTED definition, never the readback
// or profile binding. Every moved element retains its original bytes; the
// existing strict CompareRestoreDefinitionXML still checks the entire result.
func copyDefinitionLayout(text string) (string, error) {
	type element struct {
		name       xml.Name
		start, end int
		attrs      int
		hasText    bool
		children   []*element
	}
	if len(text) == 0 || len(text) > 4<<20 {
		return "", fmt.Errorf("copy definition size invalid")
	}
	d := xml.NewDecoder(strings.NewReader(text))
	var root *element
	var stack []*element
	for {
		start := int(d.InputOffset())
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		switch t := token.(type) {
		case xml.StartElement:
			n := &element{name: t.Name, start: start, attrs: len(t.Attr)}
			if len(stack) == 0 {
				if root != nil || t.Name != (xml.Name{Local: "domain"}) {
					return "", fmt.Errorf("copy definition root invalid")
				}
				root = n
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			}
			stack = append(stack, n)
			if len(stack) > 128 {
				return "", fmt.Errorf("copy definition nesting invalid")
			}
		case xml.EndElement:
			stack[len(stack)-1].end = int(d.InputOffset())
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 && strings.TrimSpace(string(t)) != "" {
				stack[len(stack)-1].hasText = true
			}
		case xml.Directive, xml.ProcInst:
			return "", fmt.Errorf("copy definition directive unsupported")
		}
	}
	if root == nil || len(stack) != 0 {
		return "", fmt.Errorf("copy definition incomplete")
	}
	type edit struct {
		start, end int
		text       string
	}
	var edits []edit
	moveBefore := func(parent *element, name, before string, emptyOnly bool) error {
		var from, to *element
		for _, n := range parent.children {
			if n.name == (xml.Name{Local: name}) {
				if from != nil {
					return fmt.Errorf("duplicate copy definition element")
				}
				from = n
			}
			if n.name == (xml.Name{Local: before}) {
				if to != nil {
					return fmt.Errorf("duplicate copy definition anchor")
				}
				to = n
			}
		}
		if from == nil || to == nil || from.start < to.start {
			return nil
		}
		if emptyOnly && (from.attrs != 0 || from.hasText || len(from.children) != 0) {
			return nil // Do not interpret or normalize a nonempty backing graph.
		}
		edits = append(edits, edit{from.start, from.end, ""}, edit{to.start, to.start, text[from.start:from.end]})
		return nil
	}
	if err := moveBefore(root, "metadata", "memory", false); err != nil {
		return "", err
	}
	for _, devices := range root.children {
		if devices.name != (xml.Name{Local: "devices"}) {
			continue
		}
		for _, device := range devices.children {
			var err error
			switch device.name {
			case xml.Name{Local: "disk"}:
				err = moveBefore(device, "backingStore", "target", true)
			case xml.Name{Local: "interface"}:
				err = moveBefore(device, "link", "address", false)
			}
			if err != nil {
				return "", err
			}
		}
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	for _, e := range edits {
		text = text[:e.start] + e.text + text[e.end:]
	}
	return text, nil
}
