package provisioner

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
)

type VolumeXML struct {
	Name, UUID, DataPath, Serial, OutsideSHA string
	OtherPaths                               []string
	start, end, devicesEnd                   int
}

// inspectVolumeXML fingerprints all configuration outside the selected DATA disk.
// Libvirt may normalize/add alias/address inside that disk after cold define.
func inspectVolumeXML(raw, target string) (VolumeXML, error) {
	var out VolumeXML
	d := xml.NewDecoder(strings.NewReader(raw))
	var stack []string
	var tokens []any
	diskStart := -1
	for {
		before := int(d.InputOffset())
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		switch t := token.(type) {
		case xml.StartElement:
			if map[string]bool{"commandline": true, "filesystem": true, "hostdev": true, "memoryBacking": true, "tpm": true, "shmem": true}[t.Name.Local] {
				return out, denyUsage("unsupported cold DATA domain dependency", nil)
			}
			stack = append(stack, t.Name.Local)
			if strings.Join(stack, "/") == "domain/devices/disk" {
				diskStart = before
			}
		case xml.EndElement:
			if strings.Join(stack, "/") == "domain/devices/disk" {
				end := int(d.InputOffset())
				block := raw[diskStart:end]
				var disk struct {
					Target struct {
						Dev string `xml:"dev,attr"`
					} `xml:"target"`
					Serial string `xml:"serial"`
					Source struct {
						File string `xml:"file,attr"`
					} `xml:"source"`
				}
				if err := xml.Unmarshal([]byte(block), &disk); err != nil {
					return out, err
				}
				if disk.Target.Dev == target {
					if out.end != 0 {
						return out, denyUsage("multiple disks in the selected DATA slot", nil)
					}
					out.start, out.end, out.DataPath = diskStart, end, disk.Source.File
					out.Serial = disk.Serial
					if err := validateDataDiskXML(block, target); err != nil {
						return out, err
					}
				}
			}
			if strings.Join(stack, "/") == "domain/devices" {
				out.devicesEnd = before
			}
			if len(stack) == 0 {
				return out, denyUsage("invalid domain XML", nil)
			}
			stack = stack[:len(stack)-1]
		case xml.Directive:
			return out, denyUsage("XML directives unsupported", nil)
		}
	}
	var identity struct {
		XMLName xml.Name `xml:"domain"`
		Name    string   `xml:"name"`
		UUID    string   `xml:"uuid"`
	}
	if err := xml.Unmarshal([]byte(raw), &identity); err != nil {
		return out, err
	}
	out.Name, out.UUID = identity.Name, identity.UUID
	if out.devicesEnd == 0 || validateUUID(out.UUID) != nil || validateSafeID("name", out.Name) != nil {
		return out, denyUsage("invalid volume domain identity", nil)
	}
	outside := raw
	if out.end != 0 {
		outside = raw[:out.start] + raw[out.end:]
	}
	d = xml.NewDecoder(strings.NewReader(outside))
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		switch t := token.(type) {
		case xml.StartElement:
			for _, a := range t.Attr {
				if (a.Name.Local == "file" || a.Name.Local == "path" || a.Name.Local == "dev") && filepath.IsAbs(a.Value) {
					out.OtherPaths = append(out.OtherPaths, a.Value)
				}
			}
			sort.Slice(t.Attr, func(i, j int) bool {
				return t.Attr[i].Name.Space+"/"+t.Attr[i].Name.Local < t.Attr[j].Name.Space+"/"+t.Attr[j].Name.Local
			})
			tokens = append(tokens, struct {
				Kind  string
				Name  xml.Name
				Attrs []xml.Attr
			}{"start", t.Name, t.Attr})
		case xml.EndElement:
			tokens = append(tokens, struct {
				Kind string
				Name xml.Name
			}{"end", t.Name})
		case xml.CharData:
			if s := strings.TrimSpace(string(t)); s != "" {
				if filepath.IsAbs(s) {
					out.OtherPaths = append(out.OtherPaths, s)
				}
				tokens = append(tokens, s)
			}
		}
	}
	b, _ := json.Marshal(tokens)
	out.OutsideSHA = fmt.Sprintf("%x", sha256.Sum256(b))
	return out, nil
}

func validateDataDiskXML(raw, targetDev string) error {
	d := xml.NewDecoder(strings.NewReader(raw))
	var stack []string
	allowed := map[string]bool{"disk": true, "disk/driver": true, "disk/source": true, "disk/target": true, "disk/alias": true, "disk/address": true, "disk/serial": true, "disk/backingStore": true}
	var driver, target, source bool
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch t := token.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			path := strings.Join(stack, "/")
			if t.Name.Space != "" || !allowed[path] {
				return denyUsage("unsupported DATA disk XML dependency", nil)
			}
			attrs := map[string]string{}
			for _, a := range t.Attr {
				if a.Name.Space != "" {
					return denyUsage("unsupported DATA disk XML namespace", nil)
				}
				attrs[a.Name.Local] = a.Value
			}
			switch path {
			case "disk":
				if attrs["type"] != "file" || attrs["device"] != "disk" || len(attrs) != 2 {
					return denyUsage("unsupported DATA disk type", nil)
				}
			case "disk/driver":
				if driver || attrs["name"] != "qemu" || attrs["type"] != "qcow2" {
					return denyUsage("DATA requires explicit qcow2 driver", nil)
				}
				driver = true
				for key := range attrs {
					if key != "name" && key != "type" && key != "discard" {
						return denyUsage("unsupported DATA driver option", nil)
					}
				}
				if attrs["discard"] != "" && attrs["discard"] != "unmap" {
					return denyUsage("unsupported DATA discard mode", nil)
				}
			case "disk/backingStore":
				if len(attrs) != 0 {
					return denyUsage("DATA disk backing store is not empty", nil)
				}
			case "disk/source":
				if source || attrs["file"] == "" {
					return denyUsage("DATA requires single file source", nil)
				}
				source = true
				for k := range attrs {
					if k != "file" && k != "index" {
						return denyUsage("unsupported DATA source attribute", nil)
					}
				}
			case "disk/target":
				if target || attrs["dev"] != targetDev || attrs["bus"] != "virtio" {
					return denyUsage("DATA requires a single virtio target", nil)
				}
				target = true
				if len(attrs) != 2 {
					return denyUsage("unsupported DATA target option", nil)
				}
			}
		case xml.CharData:
			if strings.Join(stack, "/") == "disk/backingStore" && strings.TrimSpace(string(t)) != "" {
				return denyUsage("DATA disk backing store is not empty", nil)
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		}
	}
	if !driver || !target || !source {
		return denyUsage("incomplete DATA disk profile", nil)
	}
	return nil
}

func editVolumeXML(raw string, view VolumeXML, path, target, serial string) string {
	if path == "" {
		return raw[:view.start] + raw[view.end:]
	}
	disk := fmt.Sprintf("<disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='%s'/><target dev='%s' bus='virtio'/>", xmlAttr(path), xmlAttr(target))
	if serial != "" {
		disk += "<serial>" + xmlAttr(serial) + "</serial>"
	}
	return raw[:view.devicesEnd] + disk + "</disk>" + raw[view.devicesEnd:]
}
