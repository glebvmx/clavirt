package libvirtbackend

import (
	"encoding/xml"
	"fmt"
	"strings"
)

func livePrecopyFlatVolume(text, path string, capacity uint64) (bool, error) {
	var spec struct {
		XMLName  xml.Name
		Type     string `xml:"type,attr"`
		Capacity uint64 `xml:"capacity"`
		Target   struct {
			Path   string `xml:"path"`
			Format struct {
				Type string `xml:"type,attr"`
			} `xml:"format"`
			Encryption *struct{} `xml:"encryption"`
		} `xml:"target"`
		Backing *struct {
			Attrs   []xml.Attr `xml:",any,attr"`
			Content string     `xml:",innerxml"`
		} `xml:"backingStore"`
		Encryption *struct{} `xml:"encryption"`
	}
	if len(text) > 64<<10 || xml.Unmarshal([]byte(text), &spec) != nil || spec.XMLName.Local != "volume" || spec.Type != "file" || spec.Capacity != capacity || capacity != 20<<30 || spec.Target.Path != path || spec.Target.Format.Type != "qcow2" || (spec.Backing != nil && (len(spec.Backing.Attrs) != 0 || strings.TrimSpace(spec.Backing.Content) != "")) || spec.Encryption != nil || spec.Target.Encryption != nil {
		return false, fmt.Errorf("native receiving volume differs")
	}
	return true, nil
}
