package importvm

// plainShape deliberately excludes namespaces, unknown attributes and children.
func plainShape(n node, attrs map[string]string, children int) bool {
	if n.Name.Local == "" || n.Name.Space != "" || len(n.Attrs) != len(attrs) || len(n.Children) != children {
		return false
	}
	seen := map[string]bool{}
	for _, a := range n.Attrs {
		v, ok := attrs[a.Name.Local]
		if !ok || a.Name.Space != "" || a.Value != v || seen[a.Name.Local] {
			return false
		}
		seen[a.Name.Local] = true
	}
	return true
}

// Only the existing ISA serial / serial console profile is admitted. The path
// must additionally pass regular() and alias checks; discovery never creates it.
func adoptionCharacterFile(dev node) (string, bool) {
	source, target := dev.one("source"), dev.one("target")
	path := source.attr("path")
	if !plainShape(dev, map[string]string{"type": "file"}, 2) || dev.text() != "" || path == "" || !plainShape(source, map[string]string{"path": path}, 0) || source.text() != "" || target.text() != "" {
		return "", false
	}
	switch dev.Name.Local {
	case "serial":
		model := target.one("model")
		if !plainShape(target, map[string]string{"type": "isa-serial", "port": "0"}, 1) || !plainShape(model, map[string]string{"name": "isa-serial"}, 0) || model.text() != "" {
			return "", false
		}
	case "console":
		if !plainShape(target, map[string]string{"type": "serial", "port": "0"}, 0) {
			return "", false
		}
	default:
		return "", false
	}
	return path, true
}

// Runtime peers add a libvirt-generated alias. It carries no file reference.
// Strip only the observed plain alias; every other extension remains refused.
func peerCharacterFile(dev node) (string, bool) {
	if len(dev.all("alias")) == 1 && plainShape(dev.one("alias"), map[string]string{"name": "serial0"}, 0) && dev.one("alias").text() == "" {
		children := make([]node, 0, len(dev.Children)-1)
		for _, c := range dev.Children {
			if c.Name.Local != "alias" {
				children = append(children, c)
			}
		}
		dev.Children = children
	}
	return adoptionCharacterFile(dev)
}
