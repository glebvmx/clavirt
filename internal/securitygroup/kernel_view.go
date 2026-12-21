package securitygroup

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
)

const MaxKernelJSON = 32 << 20

type KernelObservation struct {
	State      string `json:"state"` // desired | before | unknown
	Namespace  uint64 `json:"namespace"`
	ViewSHA256 string `json:"view_sha256,omitempty"`
	Absent     bool   `json:"absent"`
}

func kernelObjects(raw []byte) ([]map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > MaxKernelJSON {
		return nil, fmt.Errorf("kernel JSON exceeds bound")
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || len(root) != 1 || root["nftables"] == nil {
		return nil, fmt.Errorf("invalid kernel JSON root")
	}
	var objects []map[string]json.RawMessage
	if json.Unmarshal(root["nftables"], &objects) != nil || objects == nil {
		return nil, fmt.Errorf("invalid kernel JSON inventory")
	}
	return objects, nil
}

func kernelMeta(raw json.RawMessage) error {
	var meta struct {
		Schema int `json:"json_schema_version"`
	}
	if json.Unmarshal(raw, &meta) != nil || meta.Schema != 1 {
		return fmt.Errorf("unsupported kernel JSON schema")
	}
	return nil
}

// KernelView describes the whole owned table, not just its SHA comment. Rule
// order is significant; table/chain declaration order and kernel handles are not.
type KernelView struct {
	Comment string                  `json:"comment"`
	Chains  map[string]*KernelChain `json:"chains"`
}
type KernelChain struct {
	Device string            `json:"device"`
	Hook   string            `json:"hook"`
	Rules  []json.RawMessage `json:"rules"`
}
type kernelMatch struct {
	text  string
	value any
}

func payload(protocol, field string) any {
	return map[string]any{"payload": map[string]string{"protocol": protocol, "field": field}}
}
func match(protocol, field, op, text string, value any) kernelMatch {
	operator := ""
	if op != "==" {
		operator = op + " "
	}
	return kernelMatch{protocol + " " + field + " " + operator + text, map[string]any{"match": map[string]any{"op": op, "left": payload(protocol, field), "right": value}}}
}
func scalar(protocol, field, op, value string) kernelMatch {
	return match(protocol, field, op, value, value)
}
func integer(protocol, field string, value int) kernelMatch {
	return match(protocol, field, "==", fmt.Sprint(value), value)
}
func prefixMatch(field, text string) kernelMatch {
	p := netip.MustParsePrefix(text)
	var value any = text
	if p.Bits() == 32 {
		value = p.Addr().String()
	} else {
		value = map[string]any{"prefix": map[string]any{"addr": p.Addr().String(), "len": p.Bits()}}
	}
	return match("ip", field, "==", text, value)
}
func canonicalJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	var x any
	_ = json.Unmarshal(b, &x)
	b, _ = json.Marshal(x)
	return b
}
func appendRule(b *strings.Builder, table, chain string, c *KernelChain, verdict string, matches ...kernelMatch) {
	var text []string
	var expr []any
	for _, m := range matches {
		text = append(text, m.text)
		if m.value != nil {
			expr = append(expr, m.value)
		}
	}
	expr = append(expr, map[string]any{verdict: nil})
	fmt.Fprintf(b, "add rule netdev %s %s %s %s\n", table, chain, strings.Join(text, " "), verdict)
	c.Rules = append(c.Rules, canonicalJSON(expr))
}

// One builder emits compiler text AND the expected JSON semantic view. nft1.1.3
// omits the redundant ether-type match when ARP payload fields imply it; /32 is
// exported as an address. These narrow normalizations were read from the local
// primary manual and verified in an owned namespace, not guessed from a SHA.
func buildKernelView(p Policy, digest, table string) (string, KernelView, error) {
	var b strings.Builder
	view := KernelView{Comment: Profile + ":" + digest, Chains: map[string]*KernelChain{}}
	fmt.Fprintf(&b, "add table netdev %s\ndelete table netdev %s\nadd table netdev %s { comment \"%s\"; }\n", table, table, table, view.Comment)
	groups := map[string]Group{}
	members := map[string][]string{}
	for _, g := range p.Groups {
		groups[g.Name] = g
	}
	for _, port := range p.Ports {
		for _, g := range port.Groups {
			members[g] = append(members[g], port.IPv4+"/32")
		}
	}
	work := 0
	for i, port := range p.Ports {
		for _, direction := range []string{"egress", "ingress"} {
			hook := "ingress"
			if direction == "ingress" {
				hook = "egress"
			}
			name := fmt.Sprintf("p%d_%s", i, direction)
			c := &KernelChain{Device: port.Device, Hook: hook}
			view.Chains[name] = c
			fmt.Fprintf(&b, "add chain netdev %s %s { type filter hook %s device \"%s\" priority -500; policy drop; }\n", table, name, hook, port.Device)
			arp := []kernelMatch{{text: "ether type arp"}, integer("arp", "htype", 1), scalar("arp", "ptype", "==", "ip"), integer("arp", "hlen", 6), integer("arp", "plen", 4), match("arp", "operation", "==", "{ request, reply }", map[string]any{"set": []string{"request", "reply"}})}
			if direction == "egress" {
				appendRule(&b, table, name, c, "drop", scalar("ether", "saddr", "!=", port.MAC))
				appendRule(&b, table, name, c, "accept", append(arp, scalar("arp", "saddr ether", "==", port.MAC), scalar("arp", "saddr ip", "==", port.IPv4))...)
				appendRule(&b, table, name, c, "drop", scalar("ether", "type", "!=", "ip"))
				appendRule(&b, table, name, c, "drop", scalar("ip", "saddr", "!=", port.IPv4))
			} else {
				appendRule(&b, table, name, c, "accept", append(arp, scalar("arp", "daddr ip", "==", port.IPv4))...)
				appendRule(&b, table, name, c, "drop", scalar("ether", "type", "!=", "ip"))
				appendRule(&b, table, name, c, "drop", scalar("ether", "daddr", "!=", port.MAC))
				appendRule(&b, table, name, c, "drop", scalar("ip", "daddr", "!=", port.IPv4))
			}
			appendRule(&b, table, name, c, "drop", kernelMatch{"ip frag-off & 0x3fff != 0", map[string]any{"match": map[string]any{"op": "!=", "left": map[string]any{"&": []any{payload("ip", "frag-off"), 16383}}, "right": 0}}})
			allows := map[string][]kernelMatch{}
			for _, g := range port.Groups {
				rules := groups[g].Egress
				if direction == "ingress" {
					rules = groups[g].Ingress
				}
				for _, r := range rules {
					peers := append([]string{}, r.CIDRs...)
					for _, ref := range r.Groups {
						peers = append(peers, members[ref]...)
					}
					for _, peer := range peers {
						work++
						if work > 100000 || len(allows) > 20000 {
							return "", view, fmt.Errorf("expanded policy work exceeds bound")
						}
						field := "daddr"
						if direction == "ingress" {
							field = "saddr"
						}
						m := []kernelMatch{prefixMatch(field, peer)}
						if r.Protocol != "all" {
							m = append(m, scalar("ip", "protocol", "==", r.Protocol))
						}
						if r.SourcePort != 0 {
							m = append(m, integer(r.Protocol, "sport", int(r.SourcePort)))
						}
						if r.DestinationPort != 0 {
							m = append(m, integer(r.Protocol, "dport", int(r.DestinationPort)))
						}
						var key []string
						for _, part := range m {
							key = append(key, part.text)
						}
						allows[strings.Join(key, " ")] = m
					}
				}
			}
			keys := make([]string, 0, len(allows))
			for key := range allows {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				appendRule(&b, table, name, c, "accept", allows[key]...)
				if b.Len() > MaxOutput {
					return "", view, fmt.Errorf("expanded policy exceeds output bound")
				}
			}
		}
	}
	if len(canonicalJSON(view)) > MaxKernelJSON/2 {
		return "", view, fmt.Errorf("kernel view exceeds bound")
	}
	return b.String(), view, nil
}

func ExpectedKernelView(p Plan) (KernelView, error) {
	verified, err := Compile(p.Policy)
	if err != nil {
		return KernelView{}, err
	}
	if verified.SHA256 != p.SHA256 || verified.NFT != p.NFT {
		return KernelView{}, fmt.Errorf("kernel plan differs from canonical compiler output")
	}
	_, v, err := buildKernelView(verified.Policy, verified.SHA256, Table)
	return v, err
}

// ParseKernelView rejects every unknown object/field, extra chain/rule/set and
// foreign family/table. A modified table with a copied comment is not accepted.
func ParseKernelView(raw []byte) (KernelView, error) {
	return parseKernelView(raw, false, Table)
}

// Only the explicit rebind protocol may compare the exact old table after the
// kernel detached its deleted device. Ordinary policy/link checks stay strict.
func parseKernelView(raw []byte, detached bool, table string) (KernelView, error) {
	var out KernelView
	out.Chains = map[string]*KernelChain{}
	if len(raw) == 0 || len(raw) > MaxKernelJSON {
		return out, fmt.Errorf("kernel JSON exceeds bound")
	}
	objects, err := kernelObjects(raw)
	if err != nil {
		return out, err
	}
	tables := 0
	rules := map[string][]json.RawMessage{}
	for _, obj := range objects {
		if len(obj) != 1 {
			return out, fmt.Errorf("ambiguous kernel object")
		}
		for kind, data := range obj {
			if kind == "metainfo" {
				if err := kernelMeta(data); err != nil {
					return out, err
				}
				continue
			}
			var m map[string]json.RawMessage
			if json.Unmarshal(data, &m) != nil {
				return out, fmt.Errorf("invalid kernel object")
			}
			var allowed map[string]bool
			switch kind {
			case "table":
				allowed = map[string]bool{"family": true, "name": true, "handle": true, "comment": true}
			case "chain":
				allowed = map[string]bool{"family": true, "table": true, "name": true, "handle": true, "dev": true, "type": true, "hook": true, "prio": true, "policy": true}
			case "rule":
				allowed = map[string]bool{"family": true, "table": true, "chain": true, "handle": true, "expr": true}
			default:
				return out, fmt.Errorf("unsupported kernel object %s", kind)
			}
			for key := range m {
				if !allowed[key] {
					return out, fmt.Errorf("unsupported kernel field %s", key)
				}
			}
			str := func(key string) string { var s string; _ = json.Unmarshal(m[key], &s); return s }
			if str("family") != "netdev" {
				return out, fmt.Errorf("kernel family differs")
			}
			if kind == "table" {
				tables++
				if str("name") != table || tables != 1 {
					return out, fmt.Errorf("kernel table differs")
				}
				out.Comment = str("comment")
				continue
			}
			if str("table") != table {
				return out, fmt.Errorf("foreign kernel table object")
			}
			if kind == "chain" {
				name := str("name")
				var priority int
				validDevice := deviceName.MatchString(str("dev")) || (detached && m["dev"] == nil)
				if name == "" || out.Chains[name] != nil || str("type") != "filter" || str("policy") != "drop" || json.Unmarshal(m["prio"], &priority) != nil || priority != -500 || (str("hook") != "ingress" && str("hook") != "egress") || !validDevice {
					return out, fmt.Errorf("kernel hook/default deny differs")
				}
				out.Chains[name] = &KernelChain{Device: str("dev"), Hook: str("hook")}
			} else {
				var expr []any
				if json.Unmarshal(m["expr"], &expr) != nil || len(expr) == 0 {
					return out, fmt.Errorf("invalid kernel expression")
				}
				rules[str("chain")] = append(rules[str("chain")], canonicalJSON(expr))
			}
		}
	}
	if tables != 1 || len(out.Chains) == 0 {
		return out, fmt.Errorf("kernel table/hooks absent")
	}
	for name, r := range rules {
		c := out.Chains[name]
		if c == nil {
			return out, fmt.Errorf("rule has no declared chain")
		}
		c.Rules = r
	}
	return out, nil
}
func sameKernelView(a, b KernelView) bool { return reflect.DeepEqual(a, b) }
